local M = {}

local API_ROOT = "https://api.github.com"
local REPO = "ngcsontrh/hidefolders.koplugin"
local MAX_REDIRECTS = 5
local REDIRECT_CODES = { [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }

local function trim(value)
    if type(value) ~= "string" then
        return ""
    end
    return value:gsub("^%s+", ""):gsub("%s+$", "")
end

local function parseVersion(value)
    local core, pre = tostring(value or ""):match("^[vV]?%s*(%d+[%d%.]*)%-?([%w%.%-]*)")
    if not core then
        return nil
    end
    local parts = {}
    for number in core:gmatch("%d+") do
        parts[#parts + 1] = tonumber(number)
    end
    return parts, pre ~= "" and pre or nil
end

function M.compareVersions(a, b)
    local pa, prea = parseVersion(a)
    local pb, preb = parseVersion(b)
    if not pa or not pb then
        return nil
    end
    for i = 1, math.max(#pa, #pb) do
        local left = pa[i] or 0
        local right = pb[i] or 0
        if left ~= right then
            return left < right and -1 or 1
        end
    end
    if prea and not preb then
        return -1
    end
    if preb and not prea then
        return 1
    end
    if prea and preb and prea ~= preb then
        return prea < preb and -1 or 1
    end
    return 0
end

function M.pickAsset(release)
    if type(release) ~= "table" then
        return nil
    end
    local zips = {}
    for _, asset in ipairs(release.assets or {}) do
        local name = type(asset.name) == "string" and asset.name:lower() or ""
        if name:match("%.zip$") then
            zips[#zips + 1] = asset
            if name == "hidefolders.koplugin.zip" then
                return asset
            end
        end
    end
    if #zips == 1 then
        return zips[1]
    end
    if release.zipball_url then
        return { name = "source code (zip)", source = true, api_url = release.zipball_url }
    end
    return nil
end

local function httpGet(url, outfile)
    local socket = require("socket")
    local socket_url = require("socket.url")
    local socketutil = require("socketutil")

    for _ = 0, MAX_REDIRECTS do
        local transport = url:match("^https://") and require("ssl.https") or require("socket.http")
        local headers = {
            ["user-agent"] = "HideFolders-KOReader",
        }
        if not outfile and url:sub(1, #API_ROOT) == API_ROOT then
            headers.accept = "application/vnd.github+json"
            headers["x-github-api-version"] = "2022-11-28"
        end

        local body = {}
        local sink
        local handle
        if outfile then
            local open_err
            handle, open_err = io.open(outfile, "wb")
            if not handle then
                return nil, "Could not create the download file: " .. tostring(open_err)
            end
            socketutil:set_timeout(socketutil.FILE_BLOCK_TIMEOUT, socketutil.FILE_TOTAL_TIMEOUT)
            sink = socketutil.file_sink(handle)
        else
            socketutil:set_timeout(socketutil.LARGE_BLOCK_TIMEOUT, socketutil.LARGE_TOTAL_TIMEOUT)
            sink = socketutil.table_sink(body)
        end

        local code, response_headers, status = socket.skip(1, transport.request{
            url = url,
            method = "GET",
            headers = headers,
            sink = sink,
            redirect = false,
        })
        if handle and io.type(handle) == "file" then
            handle:close()
        end
        socketutil:reset_timeout()

        if type(code) ~= "number" then
            if outfile then
                os.remove(outfile)
            end
            return nil, tostring(code or status or "Network error")
        end
        local location = response_headers and response_headers.location
        if REDIRECT_CODES[code] and location then
            url = socket_url.absolute(url, location)
        elseif code >= 200 and code < 300 then
            return code, outfile and "" or table.concat(body), response_headers or {}
        else
            if outfile then
                os.remove(outfile)
            end
            return code, tostring(status or ("HTTP " .. tostring(code))), response_headers or {}
        end
    end
    if outfile then
        os.remove(outfile)
    end
    return nil, "Too many redirects"
end

local function latestRelease()
    local json = require("json")
    local code, body = httpGet(API_ROOT .. "/repos/" .. REPO .. "/releases/latest")
    if not code then
        return nil, "Network error: " .. trim(body)
    end
    if code ~= 200 then
        if code == 404 then
            return nil, "This repository has no stable release."
        end
        return nil, "GitHub returned HTTP " .. tostring(code)
    end
    local ok, release = pcall(json.decode, body)
    if not ok or type(release) ~= "table" or type(release.tag_name) ~= "string" then
        return nil, "Invalid response from GitHub."
    end
    local assets = {}
    for _, asset in ipairs(release.assets or {}) do
        if type(asset.name) == "string" then
            assets[#assets + 1] = {
                name = asset.name,
                size = asset.size,
                api_url = asset.url,
                download_url = asset.browser_download_url,
            }
        end
    end
    return {
        tag = release.tag_name,
        name = type(release.name) == "string" and release.name ~= "" and release.name or release.tag_name,
        body = type(release.body) == "string" and release.body or "",
        published_at = release.published_at,
        assets = assets,
        zipball_url = release.zipball_url,
    }
end

function M.checkLatest()
    return latestRelease()
end

local function isDir(path)
    local lfs = require("libs/libkoreader-lfs")
    return lfs.attributes(path, "mode") == "directory"
end

local function isFile(path)
    local lfs = require("libs/libkoreader-lfs")
    return lfs.attributes(path, "mode") == "file"
end

local function isLink(path)
    local lfs = require("libs/libkoreader-lfs")
    return lfs.symlinkattributes(path, "mode") == "link"
end

local function purge(path)
    if isLink(path) then
        os.remove(path)
    elseif isDir(path) then
        require("ffi/util").purgeDir(path)
    elseif require("libs/libkoreader-lfs").attributes(path, "mode") then
        os.remove(path)
    end
end

local function listDir(path)
    local lfs = require("libs/libkoreader-lfs")
    local entries = {}
    for entry in lfs.dir(path) do
        if entry ~= "." and entry ~= ".." and entry ~= "__MACOSX" then
            entries[#entries + 1] = entry
        end
    end
    return entries
end

local function extractArchive(archive, destination)
    local ok, Archiver = pcall(require, "ffi/archiver")
    if not ok then
        return nil, "This KOReader version does not provide archive extraction."
    end
    local reader = Archiver.Reader:new()
    if not reader:open(archive) then
        return nil, reader.err or "Could not open the downloaded archive."
    end
    for entry in reader:iterate() do
        if not reader:extractToPath(entry.path, destination .. "/" .. entry.path) then
            local err = reader.err or entry.path
            reader:close()
            return nil, err
        end
    end
    reader:close()
    return true
end

local function findPluginRoot(directory, preferred_name, depth)
    if isFile(directory .. "/main.lua") and isFile(directory .. "/_meta.lua") then
        return directory
    end
    if (depth or 0) >= 3 then
        return nil
    end
    local found = {}
    for _, entry in ipairs(listDir(directory)) do
        local path = directory .. "/" .. entry
        if isDir(path) then
            if entry == preferred_name and isFile(path .. "/main.lua") then
                return path
            end
            local root = findPluginRoot(path, preferred_name, (depth or 0) + 1)
            if root then
                found[#found + 1] = root
            end
        end
    end
    if #found == 1 then
        return found[1]
    end
    for _, root in ipairs(found) do
        if root:match("%.koplugin$") then
            return root
        end
    end
    return nil
end

function M.downloadAndInstall(plugin_path, release)
    plugin_path = tostring(plugin_path or ""):gsub("/+$", "")
    local asset = M.pickAsset(release)
    if not asset then
        return nil, "No .zip file was found in this release."
    end

    local DataStorage = require("datastorage")
    local util = require("util")
    local download_dir = DataStorage:getDataDir() .. "/cache/hidefolders"
    local ok, err = util.makePath(download_dir)
    if not ok then
        return nil, err
    end
    local archive = download_dir .. "/hidefolders.koplugin.zip"
    local url = asset.source and asset.api_url or asset.download_url
    if not url or url == "" then
        return nil, "The release does not contain a downloadable plugin file."
    end

    local code, download_err = httpGet(url, archive)
    if not code then
        return nil, "Could not download the update: " .. tostring(download_err)
    end
    if code ~= 200 then
        os.remove(archive)
        return nil, "Could not download the update: HTTP " .. tostring(code)
    end

    local parent_dir, dirname = plugin_path:match("^(.*)/([^/]+)$")
    if not parent_dir or not dirname then
        os.remove(archive)
        return nil, "Could not determine the installed plugin path."
    end
    if isLink(plugin_path) then
        os.remove(archive)
        return nil, "The installed plugin is a link, so it was not replaced."
    end

    local staging = parent_dir .. "/.hidefolders-update-staging-" .. tostring(os.time())
    purge(staging)
    ok, err = util.makePath(staging)
    if not ok then
        os.remove(archive)
        return nil, err
    end

    ok, err = extractArchive(archive, staging)
    os.remove(archive)
    if not ok then
        purge(staging)
        return nil, "Could not unpack the release: " .. tostring(err)
    end

    local root = findPluginRoot(staging, "hidefolders.koplugin", 0)
    if not root then
        purge(staging)
        return nil, "The release does not contain hidefolders.koplugin."
    end

    local backup = parent_dir .. "/." .. dirname .. ".old"
    purge(backup)
    local moved_old = false
    if isDir(plugin_path) then
        ok, err = os.rename(plugin_path, backup)
        if not ok then
            purge(staging)
            return nil, "Could not move the old version aside: " .. tostring(err)
        end
        moved_old = true
    end

    ok, err = os.rename(root, plugin_path)
    if not ok then
        if moved_old then
            os.rename(backup, plugin_path)
        end
        purge(staging)
        return nil, "Could not install the new version: " .. tostring(err)
    end
    purge(staging)
    if moved_old then
        purge(backup)
    end
    return true
end

function M.readInstalledVersion(plugin_path)
    local file = tostring(plugin_path or ""):gsub("/+$", "") .. "/_meta.lua"
    local ok, meta = pcall(dofile, file)
    if ok and type(meta) == "table" and type(meta.version) == "string" then
        return meta.version
    end
    return nil
end

return M
