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

    check("listManifestDirectory lists direct children, nested dirs, empty dirs, sorting, and file counts", function()
        local manifest_sample = {
            dirs = { "sub", "sub/deep", "Empty", "alpha/beta" },
            files = {
                { rel_path = "Zebra.epub", blob_id = "11111111-1111-4111-8111-111111111111", size = 10 },
                { rel_path = "apple.txt", blob_id = "22222222-2222-4222-8222-222222222222", size = 20 },
                { rel_path = "sub/one.pdf", blob_id = "33333333-3333-4333-8333-333333333333", size = 30 },
                { rel_path = "sub/deep/two.epub", blob_id = "44444444-4444-4444-8444-444444444444", size = 40 },
                { rel_path = "alpha/beta/three.txt", blob_id = "55555555-5555-4555-8555-555555555555", size = 50 },
            },
        }

        local root = Vault.listManifestDirectory(manifest_sample, "")
        assert(#root.dirs == 3, "Expected 3 root dirs, got " .. #root.dirs)
        assert(root.dirs[1].name == "alpha" and root.dirs[1].file_count == 1, "alpha dir mismatch")
        assert(root.dirs[2].name == "Empty" and root.dirs[2].file_count == 0, "Empty dir mismatch")
        assert(root.dirs[3].name == "sub" and root.dirs[3].file_count == 2, "sub dir mismatch")
        assert(#root.files == 2, "Expected 2 root files, got " .. #root.files)
        assert(root.files[1].name == "apple.txt" and root.files[2].name == "Zebra.epub", "root file sort mismatch")

        local sub = Vault.listManifestDirectory(manifest_sample, "/sub/")
        assert(#sub.dirs == 1 and sub.dirs[1].rel_path == "sub/deep" and sub.dirs[1].file_count == 1, "sub dirs mismatch")
        assert(#sub.files == 1 and sub.files[1].name == "one.pdf", "sub files mismatch")

        local deep = Vault.listManifestDirectory(manifest_sample, "sub/deep")
        assert(#deep.dirs == 0 and #deep.files == 1 and deep.files[1].name == "two.epub", "deep listing mismatch")

        local empty = Vault.listManifestDirectory(manifest_sample, "Empty")
        assert(#empty.dirs == 0 and #empty.files == 0, "empty listing mismatch")
    end)

    check("preview extraction preserves filename, keeps vault intact, ignores .preview, and cleans up", function()
        local src = fs.base .. "/books/reader_test"
        fs.makePath(src .. "/chapter")
        writeFile(src .. "/novel.txt", "Hidden story content 12345")
        writeFile(src .. "/chapter/part2.txt", "Chapter two content")

        local m = assert(vault:hideFolder(src))
        local listing = Vault.listManifestDirectory(m, "chapter")
        assert(#listing.files == 1, "Expected 1 file in chapter/")
        local f_entry = listing.files[1]

        local preview_path, perr = vault:extractFileForPreview(m.id, f_entry)
        assert(preview_path and not perr, "extractFileForPreview failed: " .. tostring(perr))
        assert(vault:isPreviewPath(preview_path) == true, "Expected isPreviewPath true")
        assert(vault:isPreviewPath(src .. "/chapter/part2.txt") == false, "Expected isPreviewPath false")
        assert(preview_path:match("/part2%.txt$"), "Expected original filename preserved, got " .. tostring(preview_path))
        assert(readFile(preview_path) == "Chapter two content", "Preview file content mismatch")
        assert(#vault:listHiddenFolders() == 1, "listHiddenFolders must ignore .preview directory")

        -- Also test incremental startExtractFile
        local root_file = Vault.listManifestDirectory(m, "").files[1]
        local pjob, jerr = vault:startExtractFile(m.id, root_file)
        assert(pjob and not jerr, "startExtractFile failed: " .. tostring(jerr))
        local done, derr
        repeat
            done, derr = pjob:step(0)
            assert(done ~= nil, "preview job step failed: " .. tostring(derr))
        until done
        assert(readFile(pjob.result) == "Hidden story content 12345", "Incremental preview content mismatch")

        -- cleanupPreviewFile deletes only that entry's preview dir
        assert(vault:cleanupPreviewFile(preview_path) == true, "cleanupPreviewFile should return true")
        assert(fs.attr(preview_path, "mode") == nil, "Preview file should be deleted")
        assert(fs.attr(pjob.result, "mode") == "file", "Other preview file should remain")

        -- cleanupAllPreviews removes all previews
        assert(vault:cleanupAllPreviews() == true, "cleanupAllPreviews failed")
        assert(fs.attr(vault:getPreviewDir(), "mode") == nil, ".preview dir should be removed")

        -- deleteHiddenFolder automatically cleans up previews for that folder
        local preview_del = assert(vault:extractFileForPreview(m.id, f_entry))
        assert(fs.attr(preview_del, "mode") == "file", "Preview file should exist before delete")
        assert(vault:deleteHiddenFolder(m.id))
        assert(fs.attr(preview_del, "mode") == nil, "deleteHiddenFolder must clean up previews")
        assert(fs.attr(vault:getPreviewDir(), "mode") == nil, "empty .preview dir should be removed")
    end)

    check("restoreFolder automatically cleans up folder previews", function()
        local src = fs.base .. "/books/restore_preview"
        fs.makePath(src)
        writeFile(src .. "/sample.txt", "Restore preview cleanup test")
        local m = assert(vault:hideFolder(src))
        local f_entry = Vault.listManifestDirectory(m, "").files[1]
        local preview_path = assert(vault:extractFileForPreview(m.id, f_entry))
        assert(fs.attr(preview_path, "mode") == "file", "Preview file should exist before restore")

        local restored = assert(vault:restoreFolder(m.id))
        assert(restored == src, "Restore path mismatch")
        assert(fs.attr(preview_path, "mode") == nil, "restoreFolder must clean up previews")
        assert(readFile(src .. "/sample.txt") == "Restore preview cleanup test", "Restored content mismatch")
        fs.purgeDir(src)
    end)

    check("hideFile encrypts a single file, removes original, previews, detects conflict, and restores", function()
        local file_dir = fs.base .. "/books/single_files"
        fs.makePath(file_dir)
        local file_path = file_dir .. "/private_book.epub"
        local payload = string.rep("SECRET EPUB DATA ", 500)
        writeFile(file_path, payload)

        -- hideFile rejects directories
        local bad_m, bad_err = vault:hideFile(file_dir)
        assert(bad_m == nil and bad_err, "hideFile must reject directories")

        -- Incremental hide + cancel keeps original file intact
        local cjob, cerr = vault:startHide(file_path)
        assert(cjob and cjob.entry_type == "file", "startHide on file failed: " .. tostring(cerr))
        local cdone = cjob:step(0)
        assert(cdone == false or cdone == true)
        if not cdone then
            cjob:cancel()
            assert(readFile(file_path) == payload, "Cancel must leave original file intact")
            assert(#vault:listHiddenFolders() == 0, "Cancel must remove partial vault entry")
        else
            assert(vault:restoreFolder(cjob.result.id) == file_path)
        end

        -- Full hideFile
        local fm, herr = vault:hideFile(file_path)
        assert(fm and not herr, "hideFile failed: " .. tostring(herr))
        assert(fm.entry_type == "file", "Expected entry_type == 'file'")
        assert(fm.name == "private_book.epub", "Expected original filename in manifest")
        assert(fm.file_count == 1 and fm.dir_count == 0, "Expected 1 file, 0 dirs")
        assert(fs.attr(file_path, "mode") == nil, "Original file should be removed")

        -- Preview extraction works on hidden file
        local preview_path, perr = vault:extractFileForPreview(fm.id, fm.files[1])
        assert(preview_path and not perr, "Preview of hidden file failed: " .. tostring(perr))
        assert(preview_path:match("/private_book%.epub$"), "Preview filename mismatch: " .. tostring(preview_path))
        assert(readFile(preview_path) == payload, "Preview content mismatch")

        -- TARGET_EXISTS conflict on original path
        writeFile(file_path, "EXISTING")
        local r_conf, r_code, r_target = vault:restoreFolder(fm.id)
        assert(r_conf == nil and r_code == "TARGET_EXISTS" and r_target == file_path, "Expected TARGET_EXISTS")

        -- Reject restoring into vault
        local r_vault, v_err = vault:restoreFolder(fm.id, vault.vault_dir .. "/private_book.epub")
        assert(r_vault == nil and tostring(v_err):find("vault"), "Restoring file into vault must be rejected")

        -- Restore to alternate path (also creates missing parent dir)
        local alt_file = fs.base .. "/restored_files/nested/private_book.epub"
        local restored_path, r_man = vault:restoreFolder(fm.id, alt_file)
        assert(restored_path == alt_file, "Restore path mismatch")
        assert(r_man.entry_type == "file", "Restored manifest type mismatch")
        assert(readFile(alt_file) == payload, "Restored file content mismatch")
        assert(fs.attr(preview_path, "mode") == nil, "Restore must clean up preview")
        assert(readFile(file_path) == "EXISTING", "Existing file at original path must remain untouched")
        assert(#vault:listHiddenFolders() == 0, "Vault should be empty after restore")

        -- Hide again and restore to original location
        os.remove(file_path)
        local fm2 = assert(vault:hideFile(alt_file))
        local restored_orig = assert(vault:restoreFolder(fm2.id, file_path))
        assert(restored_orig == file_path)
        assert(readFile(file_path) == payload)

        -- Hide again and delete permanently
        local fm3 = assert(vault:hideFile(file_path))
        assert(#vault:listHiddenFolders() == 1)
        assert(vault:deleteHiddenFolder(fm3.id))
        assert(#vault:listHiddenFolders() == 0)
        assert(fs.attr(file_path, "mode") == nil)

        fs.purgeDir(file_dir)
        fs.purgeDir(fs.base .. "/restored_files")
    end)

    check("startRestore cancel on file removes partial copy and keeps vault entry", function()
        local file_dir = fs.base .. "/books/cancel_file_restore"
        fs.makePath(file_dir)
        local file_path = file_dir .. "/big.bin"
        writeFile(file_path, string.rep("B", 200000))

        local fm = assert(vault:hideFile(file_path))
        local rjob = assert(vault:startRestore(fm.id))
        local done = rjob:step(0)
        assert(done == false, "Expected restore job to need multiple steps")
        rjob:cancel()
        assert(fs.attr(file_path, "mode") == nil, "Cancel must remove partial restored file")
        assert(fs.attr(file_dir, "mode") == "directory", "Cancel must NOT delete existing parent directory")
        assert(#vault:listHiddenFolders() == 1, "Cancel must keep vault entry")
        assert(vault:deleteHiddenFolder(fm.id))
        fs.purgeDir(file_dir)
    end)

    check("migrateManifests assigns entry_type = 'folder' to legacy manifests and is idempotent", function()
        local legacy_src = fs.base .. "/books/legacy_folder"
        local file_src = fs.base .. "/books/modern_file.txt"
        fs.makePath(legacy_src)
        writeFile(legacy_src .. "/a.txt", "legacy")
        writeFile(file_src, "modern")

        local lm = assert(vault:hideFolder(legacy_src))
        local fm = assert(vault:hideFile(file_src))

        -- Simulate a pre-file-support manifest without entry_type
        lm.entry_type = nil
        assert(vault:writeManifest(vault.vault_dir .. "/" .. lm.id, lm))
        assert(assert(vault:readManifest(lm.id)).entry_type == nil, "Setup failed: expected nil entry_type")

        local migrated, failed, err = vault:migrateManifests()
        assert(not err and failed == 0 and migrated == 1, "Expected 1 migrated, 0 failed")
        assert(assert(vault:readManifest(lm.id)).entry_type == "folder", "Legacy manifest should be marked 'folder'")
        assert(assert(vault:readManifest(fm.id)).entry_type == "file", "File manifest must remain 'file'")

        -- Re-running migration does nothing
        local migrated2, failed2 = vault:migrateManifests()
        assert(migrated2 == 0 and failed2 == 0, "Expected idempotent migration")

        assert(vault:deleteHiddenFolder(lm.id))
        assert(vault:deleteHiddenFolder(fm.id))
    end)

    check("copyFileToFolder and moveFileToFolder work for standalone files, cross-folder, and same-folder subfolders", function()
        local f_a_dir = fs.base .. "/books/vault_a"
        local f_b_dir = fs.base .. "/books/vault_b"
        local s_file = fs.base .. "/books/solo.txt"
        fs.makePath(f_a_dir .. "/sub1")
        fs.makePath(f_b_dir)
        writeFile(f_a_dir .. "/existing.txt", "EXISTING IN A")
        writeFile(s_file, "SOLO CONTENT 123")

        local ma = assert(vault:hideFolder(f_a_dir))
        local mb = assert(vault:hideFolder(f_b_dir))
        local ms = assert(vault:hideFile(s_file))

        local targets = assert(vault:listTargetFolders())
        assert(#targets == 3, "Expected 3 folder targets (vault_a/, vault_a/sub1/, vault_b/), got " .. #targets)

        -- Copy standalone file into vault_a/sub1
        local copied, ma_after = vault:copyFileToFolder(ms.id, ms.files[1].blob_id, ma.id, "sub1")
        assert(copied and ma_after.file_count == 2, "Expected copy into vault_a/sub1 to succeed")
        assert(copied.rel_path == "sub1/solo.txt", "Unexpected rel_path: " .. tostring(copied.rel_path))
        assert(#vault:listHiddenFolders() == 3, "Copy must keep original standalone file")

        -- Copying again to same target returns TARGET_EXISTS
        local dup, dup_err, dup_path = vault:copyFileToFolder(ms.id, ms.files[1].blob_id, ma.id, "sub1")
        assert(dup == nil and dup_err == "TARGET_EXISTS" and dup_path == "sub1/solo.txt")

        -- Move standalone file into vault_b/
        local moved, mb_after = vault:moveFileToFolder(ms.id, ms.files[1].blob_id, mb.id, "")
        assert(moved and mb_after.file_count == 1, "Expected move into vault_b to succeed")
        assert(moved.rel_path == "solo.txt")
        assert(#vault:listHiddenFolders() == 2, "Move of standalone file must remove standalone entry")

        -- Same-folder move: vault_a/existing.txt -> vault_a/sub1/existing.txt
        local existing_entry = assert(vault:readManifest(ma.id)).files[1]
        if existing_entry.rel_path ~= "existing.txt" then
            existing_entry = assert(vault:readManifest(ma.id)).files[2]
        end
        local same_err_res, same_err = vault:moveFileToFolder(ma.id, existing_entry.blob_id, ma.id, "")
        assert(same_err_res == nil and same_err == "SAME_LOCATION", "Expected SAME_LOCATION")

        local moved_sub, ma_sub = vault:moveFileToFolder(ma.id, existing_entry.blob_id, ma.id, "sub1")
        assert(moved_sub and moved_sub.rel_path == "sub1/existing.txt", "Same-folder move failed")
        assert(ma_sub.file_count == 2, "Same-folder move must preserve file_count")

        -- Verify decrypted content of both moved files via restore
        local rest_a = fs.base .. "/restored_vault_a"
        local rest_b = fs.base .. "/restored_vault_b"
        assert(vault:restoreFolder(ma.id, rest_a) == rest_a)
        assert(vault:restoreFolder(mb.id, rest_b) == rest_b)
        assert(readFile(rest_a .. "/sub1/solo.txt") == "SOLO CONTENT 123")
        assert(readFile(rest_a .. "/sub1/existing.txt") == "EXISTING IN A")
        assert(fs.attr(rest_a .. "/existing.txt", "mode") == nil, "Original path in vault_a should be gone")
        assert(readFile(rest_b .. "/solo.txt") == "SOLO CONTENT 123")

        fs.purgeDir(rest_a)
        fs.purgeDir(rest_b)
    end)

    check("Vault.sortEntries supports date, name, size, and folders_first options", function()
        local function idsOf(list)
            local out = {}
            for i, e in ipairs(list) do out[i] = e.id end
            return table.concat(out, ",")
        end
        local sample = function()
            return {
                { id = "1", name = "zebra", entry_type = "folder", hidden_at = 200, total_size = 50 },
                { id = "2", name = "Alpha.epub", entry_type = "file", hidden_at = 300, total_size = 300 },
                { id = "3", name = "beta", entry_type = "folder", hidden_at = 100, total_size = 200 },
                { id = "4", name = "mid.txt", entry_type = "file", hidden_at = 250, total_size = 100 },
            }
        end

        assert(idsOf(Vault.sortEntries(sample())) == "2,4,1,3", "default hidden_at_desc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "hidden_at_asc" })) == "3,1,4,2", "hidden_at_asc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "name_asc" })) == "2,3,4,1", "name_asc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "name_desc" })) == "1,4,3,2", "name_desc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "size_desc" })) == "2,3,4,1", "size_desc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "size_asc" })) == "1,4,3,2", "size_asc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "name_asc", folders_first = true })) == "3,1,2,4", "folders_first + name_asc mismatch")
        assert(idsOf(Vault.sortEntries(sample(), { sort_by = "hidden_at_desc", folders_first = true })) == "1,3,2,4", "folders_first + hidden_at_desc mismatch")
    end)

    check(".sdr sidecar directories are bundled with hidden files, restored, and hidden from vault browser", function()
        local book_dir = fs.base .. "/books/sdr_test"
        fs.makePath(book_dir .. "/novel.sdr")
        fs.makePath(book_dir .. "/folder_with_sdr/chapter.sdr")
        writeFile(book_dir .. "/novel.epub", "NOVEL CONTENT")
        writeFile(book_dir .. "/novel.sdr/metadata.epub.lua", "return { page = 42 }")
        writeFile(book_dir .. "/folder_with_sdr/chapter.epub", "CHAPTER CONTENT")
        writeFile(book_dir .. "/folder_with_sdr/chapter.sdr/metadata.epub.lua", "return { page = 7 }")

        -- Hide single file with paired .sdr
        local fm = assert(vault:hideFile(book_dir .. "/novel.epub"))
        assert(fs.attr(book_dir .. "/novel.epub", "mode") == nil, "Book file should be removed")
        assert(fs.attr(book_dir .. "/novel.sdr", "mode") == nil, "Paired .sdr dir should be removed")
        assert(fm.sidecar_dir == "novel.sdr", "Expected sidecar_dir recorded in manifest")
        assert(Vault.getPrimaryFile(fm).rel_path == "novel.epub", "Primary file must be novel.epub")

        -- Restore to alternate filename remaps .sdr directory name
        local alt_book = fs.base .. "/books/sdr_restored/moved_novel.epub"
        assert(vault:restoreFolder(fm.id, alt_book) == alt_book)
        assert(readFile(alt_book) == "NOVEL CONTENT")
        assert(readFile(fs.base .. "/books/sdr_restored/moved_novel.sdr/metadata.epub.lua") == "return { page = 42 }")

        -- Hide folder containing .sdr: browser and target list must hide .sdr
        local dm = assert(vault:hideFolder(book_dir .. "/folder_with_sdr"))
        local listing = Vault.listManifestDirectory(dm, "")
        assert(#listing.dirs == 0, "Expected .sdr dir hidden from listManifestDirectory, got " .. #listing.dirs)
        assert(#listing.files == 1 and listing.files[1].name == "chapter.epub")

        local targets = vault:listTargetFolders()
        for _i, t in ipairs(targets) do
            assert(not t.display_path:find("%.sdr"), "listTargetFolders must hide .sdr dirs: " .. t.display_path)
        end

        assert(vault:deleteHiddenFolder(dm.id))
        fs.purgeDir(book_dir)
        fs.purgeDir(fs.base .. "/books/sdr_restored")
    end)
end)

fs.cleanup()

if not ok_all then
    error(err_all, 0)
end

return passed
