local mocks = dofile("tests/mocks.lua")
local fs = mocks.createTempFS("hf_updater_integration")
local data_dir = fs.base .. "/data"
local plugins_dir = fs.base .. "/plugins"
local plugin_path = plugins_dir .. "/hidefolders.koplugin"

local module_names = {
    "libs/libkoreader-lfs",
    "datastorage",
    "util",
    "ffi/util",
    "socket.http",
    "ssl.https",
    "socket",
    "socket.url",
    "socketutil",
    "json",
    "ffi/archiver",
    "gettext",
}
local previous_modules = {}
for _, name in ipairs(module_names) do
    previous_modules[name] = package.loaded[name]
end

local passed = 0
local function check(name, fn)
    local ok, err = pcall(fn)
    if not ok then
        error(name .. ": " .. tostring(err))
    end
    passed = passed + 1
    print("  [PASS] " .. name)
end

local function writeFile(path, content)
    local file = assert(io.open(path, "wb"))
    file:write(content)
    file:close()
end

local function readFile(path)
    local file = assert(io.open(path, "rb"))
    local content = file:read("*a")
    file:close()
    return content
end

local function parentPath(path)
    return path:match("^(.*)/[^/]+$")
end

local function assertNoLeftoverUpdateDirs()
    assert(fs.attr(plugins_dir .. "/.hidefolders.koplugin.old", "mode") == nil, "backup directory was not removed")
    local lfs = package.loaded["libs/libkoreader-lfs"]
    for entry in lfs.dir(plugins_dir) do
        assert(not entry:match("^%.hidefolders%-update%-staging%-"), "leftover staging directory: " .. entry)
    end
end

local function makeMetaLua(version)
    return 'local _ = require("gettext")\nreturn { fullname = _("Hide Folders"), description = _("Test"), version = "' .. version .. '" }\n'
end

local function installNetworkMocks()
    local release_body = "release-json"
    local release = {
        tag_name = "v1.2.0",
        name = "Hide Folders v1.2.0",
        body = "Integration test release",
        assets = {
            {
                name = "hidefolders.koplugin.zip",
                url = "https://api.github.test/assets/123",
                browser_download_url = "https://github.com/ngcsontrh/hidefolders.koplugin/releases/download/v1.2.0/hidefolders.koplugin.zip",
            },
        },
        zipball_url = "https://api.github.com/repos/ngcsontrh/hidefolders.koplugin/zipball/v1.2.0",
    }

    package.loaded["gettext"] = function(s) return s end
    package.loaded["json"] = {
        decode = function(body)
            assert(body == release_body, "unexpected GitHub API response body")
            return release
        end,
    }

    local timeout_active = false
    local function assertTimeoutSet(sink_name)
        assert(timeout_active, "socketutil:set_timeout must be called before " .. sink_name)
    end

    local socketutil = {
        LARGE_BLOCK_TIMEOUT = 10,
        LARGE_TOTAL_TIMEOUT = 30,
        FILE_BLOCK_TIMEOUT = 15,
        FILE_TOTAL_TIMEOUT = 60,
        set_timeout = function()
            timeout_active = true
        end,
        reset_timeout = function()
            timeout_active = false
        end,
        table_sink = function(chunks)
            assertTimeoutSet("table_sink")
            return function(chunk)
                if chunk then
                    chunks[#chunks + 1] = chunk
                end
                return 1
            end
        end,
        file_sink = function(file)
            assertTimeoutSet("file_sink")
            return function(chunk)
                if not chunk then
                    file:close()
                    return 1
                end
                return file:write(chunk)
            end
        end,
    }
    package.loaded["socketutil"] = socketutil
    package.loaded["socket"] = {
        skip = function(skip_count, ...)
            return select(skip_count + 1, ...)
        end,
    }
    package.loaded["socket.url"] = {
        absolute = function(_, location)
            return location
        end,
    }

    local default_handler = function(request)
        if request.url == "https://api.github.com/repos/ngcsontrh/hidefolders.koplugin/releases/latest" then
            assert(request.headers["accept"] == "application/vnd.github+json", "missing GitHub API accept header")
            request.sink(release_body)
            request.sink(nil)
            return 1, 200, {}, "HTTP/1.1 200 OK"
        end
        if request.url == "https://github.com/ngcsontrh/hidefolders.koplugin/releases/download/v1.2.0/hidefolders.koplugin.zip" then
            assert(request.headers["accept"] == nil, "GitHub API accept header should not be sent to asset downloads")
            request.sink(nil)
            return 1, 302, { location = "https://release-assets.githubusercontent.com/hidefolders.koplugin.zip" }, "HTTP/1.1 302 Found"
        end
        if request.url == "https://release-assets.githubusercontent.com/hidefolders.koplugin.zip" then
            assert(request.headers["accept"] == nil, "GitHub API accept header should not be sent to redirect target")
            request.sink("valid-archive")
            request.sink(nil)
            return 1, 200, {}, "HTTP/1.1 200 OK"
        end
        request.sink(nil)
        return 1, 404, {}, "HTTP/1.1 404 Not Found"
    end

    local transport = {
        request = default_handler,
    }
    package.loaded["socket.http"] = {
        request = function()
            error("socket.http should not be used for https:// URLs")
        end,
    }
    package.loaded["ssl.https"] = transport

    local archive_entries = {
        ["valid-archive"] = {
            {
                path = "hidefolders.koplugin/main.lua",
                content = "-- updated plugin entry",
            },
            {
                path = "hidefolders.koplugin/_meta.lua",
                content = makeMetaLua("1.2.0"),
            },
        },
    }
    package.loaded["ffi/archiver"] = {
        Reader = {
            new = function()
                local reader = {}
                function reader:open(archive_path)
                    local archive = readFile(archive_path)
                    self.entries = archive_entries[archive]
                    if not self.entries then
                        self.err = "invalid archive fixture"
                        return false
                    end
                    return true
                end
                function reader:iterate()
                    local index = 0
                    return function()
                        index = index + 1
                        return self.entries[index]
                    end
                end
                function reader:extractToPath(entry_path, destination)
                    local entry
                    for _, candidate in ipairs(self.entries) do
                        if candidate.path == entry_path then
                            entry = candidate
                            break
                        end
                    end
                    if not entry then
                        self.err = "missing archive entry"
                        return false
                    end
                    fs.makePath(parentPath(destination))
                    writeFile(destination, entry.content)
                    return true
                end
                function reader:close() end
                return reader
            end,
        },
    }
    return release, transport, default_handler
end

local function restoreModules()
    for _, name in ipairs(module_names) do
        package.loaded[name] = previous_modules[name]
    end
    fs.cleanup()
end

local ok_all, err_all = pcall(function()
    fs.install(data_dir)
    fs.makePath(plugin_path)
    writeFile(plugin_path .. "/main.lua", "-- old plugin entry")
    writeFile(plugin_path .. "/_meta.lua", makeMetaLua("1.1.0"))

    local _, transport, default_handler = installNetworkMocks()
    package.loaded["hidefolders_updater"] = nil
    local Updater = require("hidefolders_updater")
    local latest_release

    check("GitHub release check and complete plugin update", function()
        local latest, err = Updater.checkLatest()
        assert(latest, "checkLatest failed: " .. tostring(err))
        latest_release = latest
        assert(latest.tag == "v1.2.0", "latest release tag was not parsed")
        assert(Updater.compareVersions("1.1.0", latest.tag) < 0, "new release should be newer")

        local installed, install_err = Updater.downloadAndInstall(plugin_path, latest)
        assert(installed, "downloadAndInstall failed: " .. tostring(install_err))
        assert(readFile(plugin_path .. "/main.lua") == "-- updated plugin entry")
        assert(Updater.readInstalledVersion(plugin_path) == "1.2.0")
        assertNoLeftoverUpdateDirs()
    end)

    check("failed archive extraction preserves the installed plugin", function()
        local previous_main = readFile(plugin_path .. "/main.lua")
        local previous_meta = readFile(plugin_path .. "/_meta.lua")
        transport.request = function(request)
            if request.url == "https://github.com/ngcsontrh/hidefolders.koplugin/releases/download/v1.2.0/hidefolders.koplugin.zip" then
                request.sink("invalid-archive")
                request.sink(nil)
                return 1, 200, {}, "HTTP/1.1 200 OK"
            end
            request.sink(nil)
            return 1, 404, {}, "HTTP/1.1 404 Not Found"
        end

        local installed, install_err = Updater.downloadAndInstall(plugin_path, latest_release)
        assert(not installed, "invalid archive unexpectedly installed")
        assert(install_err and install_err:find("Could not unpack", 1, true), "missing extraction error")
        assert(readFile(plugin_path .. "/main.lua") == previous_main, "old plugin entry was changed")
        assert(readFile(plugin_path .. "/_meta.lua") == previous_meta, "old plugin metadata was changed")
        assertNoLeftoverUpdateDirs()
    end)
end)

restoreModules()
package.loaded["hidefolders_updater"] = nil
if not ok_all then
    error(err_all)
end
return passed
