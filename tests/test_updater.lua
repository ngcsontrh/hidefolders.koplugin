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

return passed
