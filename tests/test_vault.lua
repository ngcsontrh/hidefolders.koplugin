local mocks = dofile("tests/mocks.lua")
mocks.installBase()

local fs = mocks.createTempFS("hf_vault_suite")
local data_dir = fs.base .. "/data"
fs.install(data_dir)

if not package.path:find("src/%?%.lua") then
    package.path = "src/?.lua;" .. package.path
end
package.loaded["hidefolders_crypto"] = nil
package.loaded["hidefolders_vault"] = nil
local Vault = require("hidefolders_vault")

local passed = 0
local function check(name, fn)
    fn()
    passed = passed + 1
    print("  [PASS] " .. name)
end

local function writeFile(path, content)
    local f = assert(io.open(path, "wb"))
    f:write(content)
    f:close()
end

local function readFile(path)
    local f = assert(io.open(path, "rb"))
    local data = f:read("*a")
    f:close()
    return data
end

print("Running test_vault.lua...")

local ok_all, err_all = pcall(function()
    fs.makePath(data_dir)
    fs.makePath(fs.base .. "/books/secret/sub")
    fs.makePath(fs.base .. "/books/secret/empty_sub")

    local vault = Vault:new()

    check("src/_meta.lua returns valid plugin metadata", function()
        local meta = dofile("src/_meta.lua")
        assert(type(meta.fullname) == "string" and meta.fullname ~= "", "Missing fullname")
        assert(type(meta.description) == "string" and meta.description ~= "", "Missing description")
    end)

    check("isProtectedPath protects root, data dir, and vault dir", function()
        assert(vault:isProtectedPath("/") == true)
        assert(vault:isProtectedPath("") == true)
        assert(vault:isProtectedPath(data_dir) == true)
        assert(vault:isProtectedPath(data_dir .. "/.hidefolders_vault") == true)
        assert(vault:isProtectedPath(data_dir .. "/.hidefolders_vault/sub") == true)
        assert(vault:isProtectedPath(fs.base .. "/books/secret") == false)
    end)

    local manifest
    check("hideFolder encrypts files, preserves subdir tree, and removes original", function()
        writeFile(fs.base .. "/books/secret/book1.epub", "EPUB CONTENT 123")
        writeFile(fs.base .. "/books/secret/sub/book2.pdf", "%PDF-1.7 FAKE PDF")

        local herr
        manifest, herr = vault:hideFolder(fs.base .. "/books/secret")
        assert(manifest and not herr, "hideFolder failed: " .. tostring(herr))
        assert(manifest.file_count == 2, "Expected 2 files, got " .. tostring(manifest.file_count))
        assert(manifest.dir_count == 2, "Expected 2 dirs, got " .. tostring(manifest.dir_count))
        assert(fs.attr(fs.base .. "/books/secret", "mode") == nil, "Original folder should be removed")
    end)

    check("listHiddenFolders returns hidden folder metadata", function()
        local list = vault:listHiddenFolders()
        assert(#list == 1, "Expected 1 hidden folder")
        assert(list[1].id == manifest.id, "Manifest ID mismatch")
        assert(list[1].name == "secret", "Folder name mismatch")
    end)

    check("restoreFolder detects TARGET_EXISTS collision", function()
        fs.makePath(fs.base .. "/books/secret")
        local res, code = vault:restoreFolder(manifest.id)
        assert(res == nil and code == "TARGET_EXISTS", "Expected TARGET_EXISTS, got " .. tostring(code))
    end)

    local alt_path = fs.base .. "/books/secret_restored"
    check("restoreFolder restores to alternate path with verified files and empty subdirs", function()
        local restored_path, r_man = vault:restoreFolder(manifest.id, alt_path)
        assert(restored_path == alt_path, "Restore path mismatch")
        assert(r_man.id == manifest.id, "Restored manifest ID mismatch")
        assert(readFile(alt_path .. "/book1.epub") == "EPUB CONTENT 123", "book1.epub content mismatch")
        assert(readFile(alt_path .. "/sub/book2.pdf") == "%PDF-1.7 FAKE PDF", "book2.pdf content mismatch")
        assert(fs.attr(alt_path .. "/empty_sub", "mode") == "directory", "Empty subdir not restored")
        assert(#vault:listHiddenFolders() == 0, "Vault should be empty after restore")
    end)

    check("startHide job runs incrementally and cancel leaves folder untouched", function()
        local src = fs.base .. "/books/stepwise"
        fs.makePath(src)
        writeFile(src .. "/a.txt", string.rep("A", 200000))
        writeFile(src .. "/b.txt", "small")

        local job, err = vault:startHide(src)
        assert(job, "startHide failed: " .. tostring(err))
        assert(#job.files == 2, "Expected 2 files in job")
        local done = job:step(0) -- one chunk only
        assert(done == false, "Expected job to need more steps")
        job:cancel()
        assert(readFile(src .. "/a.txt") == string.rep("A", 200000), "Cancel must not touch originals")
        assert(#vault:listHiddenFolders() == 0, "Cancel must remove partial vault entry")

        local job2 = assert(vault:startHide(src))
        local steps = 0
        repeat
            done, err = job2:step(0)
            steps = steps + 1
            assert(done ~= nil, "step failed: " .. tostring(err))
        until done
        assert(steps > 2, "Expected multiple steps, got " .. steps)
        assert(job2.result and job2.result.file_count == 2, "Missing manifest result")
        assert(fs.attr(src, "mode") == nil, "Original folder should be removed")

        local rjob = assert(vault:startRestore(job2.result.id))
        repeat
            done, err = rjob:step(0)
            assert(done ~= nil, "restore step failed: " .. tostring(err))
        until done
        assert(readFile(src .. "/a.txt") == string.rep("A", 200000), "Restored content mismatch")
        assert(#vault:listHiddenFolders() == 0, "Vault should be empty after restore")
        fs.purgeDir(src)
    end)

    check("deleteHiddenFolder permanently removes vault entry", function()
        local m2, herr = vault:hideFolder(alt_path)
        assert(m2 and not herr, "Second hideFolder failed: " .. tostring(herr))
        assert(#vault:listHiddenFolders() == 1, "Expected 1 hidden folder before delete")
        local ok_del, del_err = vault:deleteHiddenFolder(m2.id)
        assert(ok_del and not del_err, "deleteHiddenFolder failed: " .. tostring(del_err))
        assert(#vault:listHiddenFolders() == 0, "Vault should be empty after delete")
    end)

    check("restore to a user-chosen location validates and restores there", function()
        local src = fs.base .. "/books/movable"
        fs.makePath(src .. "/inner")
        writeFile(src .. "/note.txt", "hello")
        local m = assert(vault:hideFolder(src))

        local other_parent = fs.base .. "/elsewhere"
        fs.makePath(other_parent .. "/movable")
        local res, code, conflict = vault:restoreFolder(m.id, other_parent .. "/movable")
        assert(res == nil and code == "TARGET_EXISTS", "Expected TARGET_EXISTS for custom path, got " .. tostring(code))
        assert(conflict == other_parent .. "/movable", "Conflict path mismatch")

        local in_vault, v_err = vault:restoreFolder(m.id, vault.vault_dir .. "/movable")
        assert(in_vault == nil and tostring(v_err):find("vault"), "Restoring into vault must be rejected")

        local vault_parent, vp_err = vault:restoreFolder(m.id, vault.data_dir)
        assert(vault_parent == nil and tostring(vp_err):find("vault"), "Restoring to vault ancestor must be rejected")

        fs.purgeDir(other_parent .. "/movable")
        local target = other_parent .. "/deep/movable"
        local restored = assert(vault:restoreFolder(m.id, target))
        assert(restored == target, "Restore path mismatch")
        assert(readFile(target .. "/note.txt") == "hello", "Restored content mismatch")
        assert(fs.attr(target .. "/inner", "mode") == "directory", "Empty subdir not restored")
        assert(fs.attr(src, "mode") == nil, "Original location must stay empty")
        assert(#vault:listHiddenFolders() == 0, "Vault should be empty after restore")
        fs.purgeDir(other_parent)
    end)
end)

fs.cleanup()

if not ok_all then
    error(err_all, 0)
end

return passed
