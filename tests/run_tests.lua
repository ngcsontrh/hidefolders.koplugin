local total_passed = 0
local total_failed = 0

local function runSuite(label, fn)
    local ok, res = pcall(fn)
    if ok then
        total_passed = total_passed + (tonumber(res) or 1)
    else
        total_failed = total_failed + 1
        io.stderr:write("  [FAIL] " .. label .. ": " .. tostring(res) .. "\n")
    end
end

local function readAll(path)
    local f = assert(io.open(path, "rb"))
    local data = f:read("*a")
    f:close()
    return data
end

local function stripComments(src)
    src = src:gsub("%-%-%[(=*)%[.-%]%1%]", "")
    return src:gsub("%-%-[^\n]*", "")
end

print("=== Syntax checks ===")
local src_files = {
    "src/_meta.lua",
    "src/main.lua",
    "src/hidefolders_crypto.lua",
    "src/hidefolders_vault.lua",
    "src/hidefolders_updater.lua",
}
for _, file in ipairs(src_files) do
    runSuite("syntax " .. file, function()
        local chunk, err = loadfile(file)
        assert(chunk, err)
        print("  [PASS] syntax " .. file)
        return 1
    end)
end

print("\n=== koplugin-skill static checks ===")
runSuite("src/_meta.lua conventions", function()
    local m = stripComments(readAll("src/_meta.lua"))
    assert(m:match("require%(%s*[\"']gettext[\"']%s*%)"), "missing require('gettext')")
    assert(m:match("%f[%w_]fullname%s*="), "missing fullname")
    assert(m:match("%f[%w_]description%s*="), "missing description")
    assert(not m:match("%f[%w_.]name%s*="), "deprecated 'name' field in _meta.lua")
    print("  [PASS] src/_meta.lua conventions")
    return 1
end)

runSuite("src/.luacheckrc conventions", function()
    local config = readAll("src/.luacheckrc")
    assert(config:match('std%s*=%s*"luajit"'), "missing LuaJIT standard")
    assert(config:match("G_reader_settings"), "missing G_reader_settings global")
    assert(config:match("G_defaults"), "missing G_defaults global")
    print("  [PASS] src/.luacheckrc conventions")
    return 1
end)

runSuite("src/main.lua conventions", function()
    local raw = readAll("src/main.lua")
    local s = stripComments(raw)
    assert(s:match("WidgetContainer%s*:%s*extend"), "missing WidgetContainer:extend")
    assert(s:match("%f[%w_]name%s*=%s*[\"']hidefolders[\"']"), "missing name = 'hidefolders'")
    assert(s:match("registerToMainMenu%s*%("), "missing registerToMainMenu")
    assert(s:match("function%s+%w+[.:]addToMainMenu%s*%("), "missing addToMainMenu")
    assert(s:match("require%(%s*[\"']dispatcher[\"']%s*%)"), "missing require('dispatcher')")
    for ev in s:gmatch("registerAction%s*%([^%)]-event%s*=%s*[\"'](%w+)[\"']") do
        assert(s:match("function%s+%w+[.:]on" .. ev .. "%s*%("), "Dispatcher event '" .. ev .. "' missing on" .. ev .. "()")
    end
    if s:match("LuaSettings%s*:%s*open") then
        assert(s:match("flush%s*%("), "LuaSettings opened without flush()")
        assert(s:match("function%s+%w+[.:]onFlushSettings%s*%("), "missing onFlushSettings()")
    end
    print("  [PASS] src/main.lua conventions")
    return 1
end)

runSuite("no gettext '_' shadowing in src/main.lua", function()
    local f = assert(io.open("src/main.lua", "rb"))
    local line_no = 0
    for line in f:lines() do
        line_no = line_no + 1
        local is_gettext_decl = line:match("^local%s+_%s*=%s*require%(%s*\"gettext\"%s*%)")
        if not is_gettext_decl then
            if line:match("%f[%w_]local%s+_%f[^%w_]")
                or line:match("%f[%w_]for%s+_%f[^%w_]")
                or line:match("%f[%w_]local%s+[^=]*,%s*_%f[^%w_]")
                or line:match("%f[%w_]for%s+[^=]+,%s*_%f[^%w_]")
            then
                f:close()
                error(string.format("src/main.lua:%d shadows gettext '_': %s", line_no, line))
            end
        end
    end
    f:close()
    print("  [PASS] no gettext '_' shadowing in src/main.lua")
    return 1
end)

runSuite("no forbidden calls in src/*.lua", function()
    for _, file in ipairs(src_files) do
        local s = stripComments(readAll(file))
        assert(not s:match("[^%w_.:]print%s*%(") and not s:match("^print%s*%("), file .. " uses print()")
        assert(not s:match("%f[%w_]os%.execute%s*%("), file .. " uses os.execute()")
        assert(not s:match("%f[%w_]io%.popen%s*%("), file .. " uses io.popen()")
        assert(not s:match("%f[%w_]dofile%s*%("), file .. " uses dofile()")
        assert(not s:match("%f[%w_]loadstring%s*%("), file .. " uses loadstring()")
    end
    print("  [PASS] no forbidden calls in src/*.lua")
    return 1
end)

print("\n=== Unit & integration tests ===")
local test_files = {
    "tests/test_crypto.lua",
    "tests/test_vault.lua",
    "tests/test_updater.lua",
    "tests/test_updater_integration.lua",
}
for _, file in ipairs(test_files) do
    runSuite(file, function()
        return dofile(file)
    end)
end

print(string.format("\nSummary: %d passed, %d failed", total_passed, total_failed))
if total_failed > 0 then
    os.exit(1)
end
os.exit(0)
