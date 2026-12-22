local Updater = require("src/hidefolders_updater")

local passed = 0

local function test(label, fn)
    local ok, err = pcall(fn)
    if not ok then
        error(label .. ": " .. tostring(err))
    end
    passed = passed + 1
    print("  [PASS] " .. label)
end

test("compareVersions orders stable releases", function()
    assert(Updater.compareVersions("1.1.0", "1.2.0") == -1)
    assert(Updater.compareVersions("v1.2.0", "1.2.0") == 0)
    assert(Updater.compareVersions("1.10.0", "1.9.0") == 1)
    assert(Updater.compareVersions("1.2.0-beta", "1.2.0") == -1)
end)

test("pickAsset prefers the release zip", function()
    local asset = Updater.pickAsset({
        assets = {
            { name = "SHA256SUMS.txt" },
            { name = "hidefolders.koplugin.zip", download_url = "https://example/plug.zip" },
        },
    })
    assert(asset and asset.name == "hidefolders.koplugin.zip")
end)

test("pickAsset accepts a source archive", function()
    local asset = Updater.pickAsset({
        assets = {},
        zipball_url = "https://api.example/zipball",
    })
    assert(asset and asset.source and asset.api_url == "https://api.example/zipball")
end)

test("pickChecksumsAsset finds SHA256SUMS.txt case-insensitively", function()
    local asset = Updater.pickChecksumsAsset({
        assets = {
            { name = "hidefolders.koplugin.zip", download_url = "https://example/plug.zip" },
            { name = "sha256sums.txt", download_url = "https://example/SHA256SUMS.txt" },
        },
    })
    assert(asset and asset.download_url == "https://example/SHA256SUMS.txt")
    assert(Updater.pickChecksumsAsset({
        assets = {
            { name = "SHA256SUMS.txt" },
        },
    }) == nil)
    assert(Updater.pickChecksumsAsset({ assets = {} }) == nil)
end)

test("findExpectedSha256 parses standard, tab, binary prefix, and ignores invalid lines", function()
    local hash1 = "75c852c54727dd8cda18c9d6494e452cdd45e5658a70ffa368ead7462807c8b7"
    local hash2 = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
    local content = table.concat({
        "deadbeef  hidefolders.koplugin.zip",
        hash1 .. "  hidefolders.koplugin.zip",
        hash2 .. "\t*Other.zip",
    }, "\r\n")

    assert(Updater.findExpectedSha256(content, "hidefolders.koplugin.zip") == hash1)
    assert(Updater.findExpectedSha256(content, "other.zip") == hash2:lower())
    assert(Updater.findExpectedSha256(content, "missing.zip") == nil)
    assert(Updater.findExpectedSha256("not-a-hash  hidefolders.koplugin.zip", "hidefolders.koplugin.zip") == nil)
    assert(Updater.findExpectedSha256("", "hidefolders.koplugin.zip") == nil)
end)

test("findExpectedFileSha256s extracts plugin Lua files and rejects unsafe paths", function()
    local hash1 = "1111111111111111111111111111111111111111111111111111111111111111"
    local hash2 = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
    local content = table.concat({
        hash1 .. "  hidefolders.koplugin.zip",
        hash1 .. "  hidefolders.koplugin/main.lua",
        hash2 .. "\t*./hidefolders.koplugin/_meta.lua",
        hash1 .. "  hidefolders.koplugin/../evil.lua",
        hash1 .. "  hidefolders.koplugin/sub\\evil.lua",
        "badhash  hidefolders.koplugin/bad.lua",
    }, "\n")

    local entries = Updater.findExpectedFileSha256s(content)
    assert(#entries == 2, "expected exactly 2 valid plugin file entries, got " .. tostring(#entries))
    assert(entries[1].path == "main.lua" and entries[1].sha256 == hash1)
    assert(entries[2].path == "_meta.lua" and entries[2].sha256 == hash2:lower())
end)

return passed
