local DataStorage = require("datastorage")
local crypto = require("hidefolders_crypto")
local ffiUtil = require("ffi/util")
local json = require("json")
local lfs = require("libs/libkoreader-lfs")
local logger = require("logger")
local util = require("util")

local Vault = {}
Vault.__index = Vault

local KEY_FILENAME = ".key"
local MANIFEST_FILENAME = "manifest.bin"
local BLOBS_DIRNAME = "blobs"
local PREVIEW_DIRNAME = ".preview"

local function readFileAll(path)
    local f, err = io.open(path, "rb")
    if not f then
        return nil, err
    end
    local data = f:read("*a")
    f:close()
    return data
end

local function writeFileAtomic(path, data)
    local tmp = path .. ".tmp"
    local f, err = io.open(tmp, "wb")
    if not f then
        return false, err
    end
    local ok_w, w_err = f:write(data)
    if not ok_w then
        f:close()
        os.remove(tmp)
        return false, w_err
    end
    local ok_c, c_err = f:close()
    if not ok_c then
        os.remove(tmp)
        return false, c_err
    end
    os.remove(path)
    local ok_ren, ren_err = os.rename(tmp, path)
    if not ok_ren then
        os.remove(tmp)
        return false, ren_err
    end
    return true
end

local function isValidFolderId(folder_id)
    return type(folder_id) == "string"
        and folder_id:match("^[0-9a-f][0-9a-f%-]+[0-9a-f]$") ~= nil
        and not folder_id:find("..", 1, true)
end

local function isSameOrDescendant(path, base)
    if path == base then
        return true
    end
    if base == "/" then
        return path:sub(1, 1) == "/"
    end
    local prefix = base .. "/"
    return path:sub(1, #prefix) == prefix
end

function Vault.normalizePath(path)
    if type(path) ~= "string" then
        return ""
    end
    local norm = path:gsub("\\", "/"):gsub("/+", "/")
    while #norm > 1 and norm:sub(-1) == "/" do
        norm = norm:sub(1, -2)
    end
    return norm
end

function Vault.splitParentAndName(path)
    local norm = Vault.normalizePath(path)
    if norm == "" or norm == "/" then
        return "/", norm
    end
    local parent, name = norm:match("^(.*)/([^/]+)$")
    if not parent or parent == "" then
        parent = "/"
    end
    return parent, name or norm
end

function Vault:new(vault_dir)
    local obj = setmetatable({}, self)
    local data_dir = DataStorage:getDataDir()
    obj.vault_dir = Vault.normalizePath(vault_dir or (data_dir .. "/.hidefolders_vault"))
    obj.data_dir = Vault.normalizePath(data_dir)
    obj.key_path = obj.vault_dir .. "/" .. KEY_FILENAME
    obj.key = nil
    obj:ensureInitialized()
    return obj
end

function Vault:ensureInitialized()
    if lfs.attributes(self.vault_dir, "mode") ~= "directory" then
        local ok, err = util.makePath(self.vault_dir)
        if not ok then
            logger.err("hidefolders: failed to create vault dir:", self.vault_dir, err)
            return false, "Cannot create vault directory: " .. tostring(err)
        end
    end

    if self.key and #self.key == 32 then
        return true
    end

    local key_data = readFileAll(self.key_path)
    if key_data then
        if #key_data == 32 then
            self.key = key_data
            return true
        end
        logger.err("hidefolders: vault key file has invalid length:", #key_data)
        return false, "Vault key file is corrupted"
    end

    local new_key = crypto.randomBytes(32)
    local ok, err = writeFileAtomic(self.key_path, new_key)
    if not ok then
        return false, "Cannot create vault key: " .. tostring(err)
    end
    self.key = new_key
    return true
end

function Vault:isVaultPath(path)
    local norm = Vault.normalizePath(path)
    if norm == "" then
        return false
    end
    return isSameOrDescendant(norm, self.vault_dir) or isSameOrDescendant(self.vault_dir, norm)
end

function Vault:isProtectedPath(path)
    local norm = Vault.normalizePath(path)
    if norm == "" or norm == "/" then
        return true
    end
    if self.data_dir ~= "" and isSameOrDescendant(self.data_dir, norm) then
        return true
    end
    return self:isVaultPath(norm)
end

local function purgeDirLua(dir_path)
    local mode = lfs.symlinkattributes(dir_path, "mode")
    if not mode then
        return true
    end
    if mode ~= "directory" then
        return os.remove(dir_path)
    end
    for entry in lfs.dir(dir_path) do
        if entry ~= "." and entry ~= ".." then
            local ok, err = purgeDirLua(dir_path .. "/" .. entry)
            if not ok then
                return false, err
            end
        end
    end
    return lfs.rmdir(dir_path)
end

function Vault:purgeDir(dir_path)
    local norm = Vault.normalizePath(dir_path)
    if norm == "" or norm == "/" then
        return false, "Refusing to purge root directory"
    end
    if ffiUtil and type(ffiUtil.purgeDir) == "function" then
        local ok, res = pcall(ffiUtil.purgeDir, norm)
        if ok and res ~= false and not lfs.symlinkattributes(norm, "mode") then
            return true
        end
        if not ok then
            logger.warn("hidefolders: ffiUtil.purgeDir failed, falling back:", res)
        end
    end
    return purgeDirLua(norm)
end

function Vault:writeManifest(entry_dir, manifest)
    local ok_enc, encoded = pcall(json.encode, manifest)
    if not ok_enc or not encoded then
        return false, "Cannot encode manifest JSON: " .. tostring(encoded)
    end
    local encrypted, enc_err = crypto.encryptBuffer(encoded, self.key)
    if not encrypted then
        return false, "Cannot encrypt manifest: " .. tostring(enc_err)
    end
    local ok_w, w_err = writeFileAtomic(entry_dir .. "/" .. MANIFEST_FILENAME, encrypted)
    if not ok_w then
        return false, "Cannot write manifest: " .. tostring(w_err)
    end
    return true
end

function Vault:readManifest(folder_id)
    if not isValidFolderId(folder_id) then
        return nil, "Invalid hidden folder ID"
    end
    local ok_init, init_err = self:ensureInitialized()
    if not ok_init then
        return nil, init_err
    end
    local ciphertext, r_err = readFileAll(self.vault_dir .. "/" .. folder_id .. "/" .. MANIFEST_FILENAME)
    if not ciphertext then
        return nil, "Cannot read manifest: " .. tostring(r_err)
    end
    local plaintext, dec_err = crypto.decryptBuffer(ciphertext, self.key)
    if not plaintext then
        return nil, "Cannot decrypt manifest: " .. tostring(dec_err)
    end
    local ok_json, manifest = pcall(json.decode, plaintext)
    if not ok_json or type(manifest) ~= "table" then
        return nil, "Manifest JSON is corrupted"
    end
    return manifest
end

function Vault:migrateManifests()
    local ok_init, init_err = self:ensureInitialized()
    if not ok_init then
        return 0, 0, init_err
    end

    local migrated = 0
    local failed = 0
    for entry in lfs.dir(self.vault_dir) do
        if entry ~= "." and entry ~= ".." and entry ~= KEY_FILENAME and isValidFolderId(entry) then
            local entry_dir = self.vault_dir .. "/" .. entry
            if lfs.attributes(entry_dir, "mode") == "directory" then
                local manifest, err = self:readManifest(entry)
                if not manifest then
                    failed = failed + 1
                    logger.warn("hidefolders: skipping unreadable manifest during migration:", entry, err)
                elseif manifest.entry_type ~= "file" and manifest.entry_type ~= "folder" then
                    manifest.entry_type = "folder"
                    local ok_w, w_err = self:writeManifest(entry_dir, manifest)
                    if ok_w then
                        migrated = migrated + 1
                    else
                        failed = failed + 1
                        logger.err("hidefolders: failed to migrate manifest:", entry, w_err)
                    end
                end
            end
        end
    end

    return migrated, failed
end

local Job = {}
Job.__index = Job

function Job:fraction()
    if self.bytes_total > 0 then
        return math.min(1, self.bytes_done / self.bytes_total)
    end
    if #self.files > 0 then
        return self.files_done / #self.files
    end
    return 1
end

function Job:_fail(err)
    if self.current then
        self.current:abort()
        self.current = nil
    end
    self.failed = true
    self:cleanup()
    return nil, err
end

function Job:step(budget_s)
    if self.finished then
        return true
    end
    if self.failed or self.cancelled then
        return nil, "Job is no longer active"
    end
    local deadline = os.clock() + (budget_s or math.huge)
    repeat
        if not self.current then
            local idx = self.files_done + 1
            if idx > #self.files then
                local ok_fin, fin_err = self:finalize()
                if not ok_fin then
                    return self:_fail(fin_err)
                end
                self.finished = true
                return true
            end
            local fjob, open_err = self:openFile(self.files[idx])
            if not fjob then
                return self:_fail(open_err)
            end
            self.current = fjob
        end
        local done, info = self.current:step()
        if done == nil then
            local rel = self.files[self.files_done + 1].rel_path
            self.current = nil
            return self:_fail("Failed to process " .. tostring(rel) .. ": " .. tostring(info))
        elseif done then
            self:fileDone(self.files[self.files_done + 1], self.current.result)
            self.current = nil
            self.files_done = self.files_done + 1
        else
            self.bytes_done = self.bytes_done + info
        end
    until os.clock() >= deadline
    return false
end

function Job:cancel()
    if self.finished or self.failed or self.cancelled then
        return
    end
    self.cancelled = true
    if self.current then
        self.current:abort()
        self.current = nil
    end
    self:cleanup()
end

local function newJob(fields)
    fields.files_done = 0
    fields.bytes_done = 0
    fields.bytes_total = fields.bytes_total or 0
    return setmetatable(fields, Job)
end

local function runJobToEnd(job)
    while true do
        local done, err = job:step()
        if done == nil then
            return nil, err
        end
        if done then
            return true
        end
    end
end

local function isSidecarDirName(name)
    return type(name) == "string" and name:sub(-4) == ".sdr"
end

local function hasSidecarSegment(rel_path)
    if type(rel_path) ~= "string" then
        return false
    end
    for seg in rel_path:gmatch("[^/]+") do
        if isSidecarDirName(seg) then
            return true
        end
    end
    return false
end

local function getDocSidecarDir(doc_path)
    if type(doc_path) ~= "string" or doc_path == "" then
        return nil
    end
    local base = doc_path:match("(.*)%.") or doc_path
    return base .. ".sdr"
end

function Vault.getPrimaryFile(manifest)
    if type(manifest) ~= "table" or type(manifest.files) ~= "table" then
        return nil
    end
    if manifest.entry_type == "file" then
        for _i, f in ipairs(manifest.files) do
            if f.rel_path == manifest.name then
                return f
            end
        end
    end
    return manifest.files[1]
end

function Vault:startHide(target_path)
    local ok_init, init_err = self:ensureInitialized()
    if not ok_init then
        return nil, init_err
    end

    local norm_path = Vault.normalizePath(target_path)
    if self:isProtectedPath(norm_path) then
        return nil, "This item is protected and cannot be hidden"
    end
    local attr = lfs.symlinkattributes(norm_path)
    if not attr then
        return nil, "Selected path is not a valid file or folder"
    end
    if attr.mode == "link" then
        return nil, "Symbolic links cannot be hidden"
    end
    if attr.mode ~= "directory" and attr.mode ~= "file" then
        return nil, "Selected path is not a valid file or folder"
    end

    local is_file = attr.mode == "file"
    local entry_name = select(2, Vault.splitParentAndName(norm_path))
    local dirs = {}
    local files = {}
    local bytes_total = 0
    local skipped_symlinks = 0
    local sidecar_abs = nil
    local sidecar_name = nil

    local function walk(abs_dir, rel_dir)
        for entry in lfs.dir(abs_dir) do
            if entry ~= "." and entry ~= ".." then
                local abs_child = abs_dir .. "/" .. entry
                local rel_child = rel_dir == "" and entry or (rel_dir .. "/" .. entry)
                local child_attr = lfs.symlinkattributes(abs_child)
                if not child_attr then
                    return false, "Cannot inspect: " .. rel_child
                elseif child_attr.mode == "link" then
                    skipped_symlinks = skipped_symlinks + 1
                    logger.warn("hidefolders: skipping symlink:", abs_child)
                elseif child_attr.mode == "directory" then
                    dirs[#dirs + 1] = rel_child
                    local ok_sub, sub_err = walk(abs_child, rel_child)
                    if not ok_sub then
                        return false, sub_err
                    end
                elseif child_attr.mode == "file" then
                    bytes_total = bytes_total + (tonumber(child_attr.size) or 0)
                    files[#files + 1] = {
                        abs_path = abs_child,
                        rel_path = rel_child,
                        mtime = child_attr.modification or 0,
                    }
                end
            end
        end
        return true
    end

    if is_file then
        bytes_total = tonumber(attr.size) or 0
        files[1] = {
            abs_path = norm_path,
            rel_path = entry_name,
            mtime = attr.modification or 0,
        }
        local candidate_sdr = getDocSidecarDir(norm_path)
        if candidate_sdr and lfs.symlinkattributes(candidate_sdr, "mode") == "directory" and not self:isProtectedPath(candidate_sdr) then
            sidecar_abs = candidate_sdr
            sidecar_name = select(2, Vault.splitParentAndName(candidate_sdr))
            dirs[#dirs + 1] = sidecar_name
            local ok_sdr, sdr_err = walk(candidate_sdr, sidecar_name)
            if not ok_sdr then
                return nil, sdr_err
            end
        end
    else
        local ok_walk, walk_err = walk(norm_path, "")
        if not ok_walk then
            return nil, walk_err
        end
    end

    local entry_id = crypto.uuid4()
    local entry_dir = self.vault_dir .. "/" .. entry_id
    local blobs_dir = entry_dir .. "/" .. BLOBS_DIRNAME

    local ok_mk, mk_err = util.makePath(blobs_dir)
    if not ok_mk then
        self:purgeDir(entry_dir)
        return nil, "Cannot create vault entry directory: " .. tostring(mk_err)
    end

    local vault = self
    local out_files = {}
    local total_size = 0

    local job = newJob{
        kind = "hide",
        entry_type = is_file and "file" or "folder",
        name = entry_name,
        files = files,
        bytes_total = bytes_total,
    }

    function job.openFile(_self, f)
        f.blob_id = crypto.uuid4()
        return crypto.openEncryptJob(f.abs_path, blobs_dir .. "/" .. f.blob_id, vault.key)
    end

    function job.fileDone(_self, f, res)
        total_size = total_size + res.size
        out_files[#out_files + 1] = {
            rel_path = f.rel_path,
            blob_id = f.blob_id,
            size = res.size,
            checksum = res.checksum,
            mtime = f.mtime,
        }
    end

    function job.finalize(self_job)
        local manifest = {
            version = 2,
            entry_type = is_file and "file" or "folder",
            id = entry_id,
            name = entry_name,
            original_path = norm_path,
            sidecar_dir = sidecar_name,
            hidden_at = os.time(),
            file_count = #out_files,
            dir_count = #dirs,
            total_size = total_size,
            skipped_symlinks = skipped_symlinks,
            dirs = dirs,
            files = out_files,
        }
        local ok_man, man_err = vault:writeManifest(entry_dir, manifest)
        if not ok_man then
            return false, man_err
        end
        self_job.result = manifest
        local ok_del, del_err
        if is_file then
            ok_del, del_err = os.remove(norm_path)
            if ok_del and sidecar_abs then
                local ok_sdr_del, sdr_del_err = vault:purgeDir(sidecar_abs)
                if not ok_sdr_del then
                    logger.warn("hidefolders: hid file, but failed to remove sidecar dir:", sidecar_abs, sdr_del_err)
                end
            end
        else
            ok_del, del_err = vault:purgeDir(norm_path)
        end
        if not ok_del then
            local label = is_file and "file" or "folder"
            logger.err("hidefolders: encrypted safely, but failed to delete original " .. label .. ":", norm_path, del_err)
            self_job.warning = "Encrypted into vault, but could not remove original " .. label .. ": " .. tostring(del_err)
        end
        return true
    end

    function job.cleanup(_self)
        vault:purgeDir(entry_dir)
    end

    return job
end

function Vault:hideFolder(folder_path)
    local job, err = self:startHide(folder_path)
    if not job then
        return nil, err
    end
    local ok, run_err = runJobToEnd(job)
    if not ok then
        return nil, run_err
    end
    return job.result, job.warning
end

function Vault:hideFile(file_path)
    local norm_path = Vault.normalizePath(file_path)
    if lfs.symlinkattributes(norm_path, "mode") ~= "file" then
        return nil, "Selected path is not a valid file"
    end
    return self:hideFolder(norm_path)
end

function Vault.sortEntries(entries, sort_opts)
    local opts = sort_opts or {}
    local sort_by = opts.sort_by or "hidden_at_desc"
    local folders_first = opts.folders_first == true

    local function compareByNameAsc(a, b)
        local la = (a.name or a.id or ""):lower()
        local lb = (b.name or b.id or ""):lower()
        if la ~= lb then
            return la < lb
        end
        local na = a.name or a.id or ""
        local nb = b.name or b.id or ""
        if na ~= nb then
            return na < nb
        end
        return (a.id or "") < (b.id or "")
    end

    table.sort(entries, function(a, b)
        if folders_first then
            local a_is_folder = a.entry_type ~= "file"
            local b_is_folder = b.entry_type ~= "file"
            if a_is_folder ~= b_is_folder then
                return a_is_folder
            end
        end

        if sort_by == "hidden_at_asc" then
            local ta = a.hidden_at or 0
            local tb = b.hidden_at or 0
            if ta ~= tb then
                return ta < tb
            end
            return compareByNameAsc(a, b)
        elseif sort_by == "name_asc" then
            return compareByNameAsc(a, b)
        elseif sort_by == "name_desc" then
            local la = (a.name or a.id or ""):lower()
            local lb = (b.name or b.id or ""):lower()
            if la ~= lb then
                return la > lb
            end
            local na = a.name or a.id or ""
            local nb = b.name or b.id or ""
            if na ~= nb then
                return na > nb
            end
            return (a.id or "") > (b.id or "")
        elseif sort_by == "size_desc" then
            local sa = tonumber(a.total_size) or 0
            local sb = tonumber(b.total_size) or 0
            if sa ~= sb then
                return sa > sb
            end
            return compareByNameAsc(a, b)
        elseif sort_by == "size_asc" then
            local sa = tonumber(a.total_size) or 0
            local sb = tonumber(b.total_size) or 0
            if sa ~= sb then
                return sa < sb
            end
            return compareByNameAsc(a, b)
        else
            local ta = a.hidden_at or 0
            local tb = b.hidden_at or 0
            if ta ~= tb then
                return ta > tb
            end
            return compareByNameAsc(a, b)
        end
    end)

    return entries
end

function Vault:listHiddenFolders(sort_opts)
    local ok_init, init_err = self:ensureInitialized()
    if not ok_init then
        return {}, init_err
    end

    local results = {}
    for entry in lfs.dir(self.vault_dir) do
        if entry ~= "." and entry ~= ".." and entry ~= KEY_FILENAME and isValidFolderId(entry) then
            local full = self.vault_dir .. "/" .. entry
            if lfs.attributes(full, "mode") == "directory" then
                local manifest, err = self:readManifest(entry)
                if manifest then
                    results[#results + 1] = manifest
                else
                    logger.warn("hidefolders: skipping unreadable vault entry:", entry, err)
                end
            end
        end
    end

    return Vault.sortEntries(results, sort_opts)
end

function Vault:startRestore(folder_id, target_path_override)
    local manifest, read_err = self:readManifest(folder_id)
    if not manifest then
        return nil, read_err
    end

    local is_file = manifest.entry_type == "file"
    local dest_root = Vault.normalizePath(target_path_override or manifest.original_path)
    if dest_root == "" or dest_root == "/" then
        return nil, "Invalid restore destination path"
    end
    if self:isVaultPath(dest_root) then
        return nil, "Cannot restore into the vault directory"
    end

    if lfs.symlinkattributes(dest_root, "mode") then
        return nil, "TARGET_EXISTS", dest_root
    end

    local files = manifest.files or {}
    local sidecar_dest = nil
    local sidecar_existed = false
    if is_file then
        if #files < 1 then
            return nil, "Corrupted file entry in manifest"
        end
        local parent_dir = Vault.splitParentAndName(dest_root)
        if lfs.attributes(parent_dir, "mode") ~= "directory" then
            local ok_p, p_err = util.makePath(parent_dir)
            if not ok_p then
                return nil, "Cannot create restore parent folder: " .. tostring(p_err)
            end
        end
        if manifest.sidecar_dir and manifest.sidecar_dir ~= "" then
            sidecar_dest = getDocSidecarDir(dest_root)
            sidecar_existed = sidecar_dest ~= nil and lfs.symlinkattributes(sidecar_dest, "mode") ~= nil
        end
    else
        local ok_root, root_err = util.makePath(dest_root)
        if not ok_root then
            return nil, "Cannot create restore folder: " .. tostring(root_err)
        end

        local dirs = manifest.dirs or {}
        for _i, rel_dir in ipairs(dirs) do
            if type(rel_dir) ~= "string" or rel_dir:find("..", 1, true) then
                self:purgeDir(dest_root)
                return nil, "Invalid directory path in manifest"
            end
            local ok_d, d_err = util.makePath(dest_root .. "/" .. rel_dir)
            if not ok_d then
                self:purgeDir(dest_root)
                return nil, "Cannot recreate subfolder " .. rel_dir .. ": " .. tostring(d_err)
            end
        end
    end

    local bytes_total = 0
    for _i, entry in ipairs(files) do
        if type(entry.rel_path) ~= "string" or entry.rel_path:find("..", 1, true) or not isValidFolderId(entry.blob_id) then
            if not is_file then
                self:purgeDir(dest_root)
            end
            return nil, "Corrupted file entry in manifest"
        end
        bytes_total = bytes_total + (tonumber(entry.size) or 0)
    end

    local vault = self
    local entry_dir = self.vault_dir .. "/" .. folder_id
    local blobs_dir = entry_dir .. "/" .. BLOBS_DIRNAME

    local job = newJob{
        kind = "restore",
        entry_type = is_file and "file" or "folder",
        name = manifest.name or folder_id,
        manifest = manifest,
        files = files,
        bytes_total = bytes_total,
    }

    function job.openFile(_self, entry)
        local dst_path
        if is_file then
            local sdr_prefix = manifest.sidecar_dir and (manifest.sidecar_dir .. "/")
            if sdr_prefix and sidecar_dest and entry.rel_path:sub(1, #sdr_prefix) == sdr_prefix then
                dst_path = sidecar_dest .. "/" .. entry.rel_path:sub(#sdr_prefix + 1)
            else
                dst_path = dest_root
            end
        else
            dst_path = dest_root .. "/" .. entry.rel_path
        end
        local parent_dir = Vault.splitParentAndName(dst_path)
        if lfs.attributes(parent_dir, "mode") ~= "directory" then
            local ok_p, p_err = util.makePath(parent_dir)
            if not ok_p then
                return nil, "Cannot create parent directory for " .. entry.rel_path .. ": " .. tostring(p_err)
            end
        end
        return crypto.openDecryptJob(blobs_dir .. "/" .. entry.blob_id, dst_path, vault.key, entry.checksum)
    end

    function job.fileDone() end

    function job.finalize(self_job)
        vault:cleanupFolderPreviews(folder_id)
        local ok_del, del_err = vault:purgeDir(entry_dir)
        if not ok_del then
            logger.warn("hidefolders: restored entry, but failed to clean vault entry:", entry_dir, del_err)
        end
        self_job.result = dest_root
        return true
    end

    function job.cleanup(_self)
        if is_file then
            os.remove(dest_root)
            if sidecar_dest and not sidecar_existed then
                vault:purgeDir(sidecar_dest)
            end
        else
            vault:purgeDir(dest_root)
        end
    end

    return job
end

function Vault:restoreFolder(folder_id, target_path_override)
    local job, err, conflict = self:startRestore(folder_id, target_path_override)
    if not job then
        return nil, err, conflict
    end
    local ok, run_err = runJobToEnd(job)
    if not ok then
        return nil, run_err
    end
    return job.result, job.manifest
end

function Vault:getPreviewDir()
    return self.vault_dir .. "/" .. PREVIEW_DIRNAME
end

function Vault:isPreviewPath(path)
    local norm = Vault.normalizePath(path)
    if norm == "" then
        return false
    end
    return isSameOrDescendant(norm, self:getPreviewDir())
end

function Vault:getPreviewFilePath(folder_id, file_entry)
    if not isValidFolderId(folder_id) then
        return nil, "Invalid hidden folder ID"
    end
    if type(file_entry) ~= "table" or not isValidFolderId(file_entry.blob_id) then
        return nil, "Invalid file entry"
    end
    if type(file_entry.rel_path) ~= "string" or file_entry.rel_path == "" or file_entry.rel_path:find("..", 1, true) then
        return nil, "Invalid file path in manifest"
    end
    local basename = select(2, Vault.splitParentAndName(file_entry.rel_path))
    if not basename or basename == "" or basename == "/" or basename == "." or basename == ".." then
        return nil, "Invalid file name in manifest"
    end
    local entry_preview_dir = self:getPreviewDir() .. "/" .. folder_id .. "/" .. file_entry.blob_id
    return entry_preview_dir .. "/" .. basename, entry_preview_dir
end

local function normalizeRelDir(rel_dir)
    if type(rel_dir) ~= "string" then
        return ""
    end
    local norm = rel_dir:gsub("\\", "/"):gsub("/+", "/")
    norm = norm:gsub("^/+", ""):gsub("/+$", "")
    return norm
end

local function sortByNameCI(a, b)
    local la = (a.name or ""):lower()
    local lb = (b.name or ""):lower()
    if la ~= lb then
        return la < lb
    end
    return (a.name or "") < (b.name or "")
end

function Vault.listManifestDirectory(manifest, rel_dir)
    local cur = normalizeRelDir(rel_dir)
    local prefix = cur == "" and "" or (cur .. "/")
    local dir_map = {}
    local dirs = {}
    local files = {}

    local function ensureDir(child_name)
        if not child_name or child_name == "" or isSidecarDirName(child_name) or dir_map[child_name] then
            return false
        end
        local child_rel = prefix == "" and child_name or (prefix .. child_name)
        local item = {
            name = child_name,
            rel_path = child_rel,
            file_count = 0,
        }
        dir_map[child_name] = item
        dirs[#dirs + 1] = item
        return true
    end

    for _i, d in ipairs((manifest and manifest.dirs) or {}) do
        if type(d) == "string" then
            local nd = normalizeRelDir(d)
            if nd ~= "" and (prefix == "" or nd:sub(1, #prefix) == prefix) then
                local rest = prefix == "" and nd or nd:sub(#prefix + 1)
                if rest ~= "" then
                    local child = rest:match("^([^/]+)")
                    ensureDir(child)
                end
            end
        end
    end

    for _i, f in ipairs((manifest and manifest.files) or {}) do
        if type(f) == "table" and type(f.rel_path) == "string" then
            local nf = normalizeRelDir(f.rel_path)
            if nf ~= "" and (prefix == "" or nf:sub(1, #prefix) == prefix) then
                local rest = prefix == "" and nf or nf:sub(#prefix + 1)
                if rest ~= "" then
                    local child, tail = rest:match("^([^/]+)/(.*)$")
                    if child and tail then
                        if not isSidecarDirName(child) then
                            ensureDir(child)
                            if dir_map[child] then
                                dir_map[child].file_count = dir_map[child].file_count + 1
                            end
                        end
                    else
                        files[#files + 1] = {
                            name = rest,
                            rel_path = f.rel_path,
                            blob_id = f.blob_id,
                            size = f.size,
                            checksum = f.checksum,
                            mtime = f.mtime,
                        }
                    end
                end
            end
        end
    end

    table.sort(dirs, sortByNameCI)
    table.sort(files, sortByNameCI)
    return {
        dirs = dirs,
        files = files,
    }
end

function Vault:startExtractFile(folder_id, file_entry)
    local ok_init, init_err = self:ensureInitialized()
    if not ok_init then
        return nil, init_err
    end

    local dst_path, entry_preview_dir = self:getPreviewFilePath(folder_id, file_entry)
    if not dst_path then
        return nil, entry_preview_dir
    end

    local blob_path = self.vault_dir .. "/" .. folder_id .. "/" .. BLOBS_DIRNAME .. "/" .. file_entry.blob_id
    if lfs.attributes(blob_path, "mode") ~= "file" then
        return nil, "Encrypted file blob not found"
    end

    local ok_mk, mk_err = util.makePath(entry_preview_dir)
    if not ok_mk then
        return nil, "Cannot create preview directory: " .. tostring(mk_err)
    end

    local vault = self
    local basename = select(2, Vault.splitParentAndName(file_entry.rel_path))
    local job = newJob{
        kind = "preview",
        name = basename,
        files = { file_entry },
        bytes_total = tonumber(file_entry.size) or 0,
    }

    function job.openFile(_self, entry)
        return crypto.openDecryptJob(blob_path, dst_path, vault.key, entry.checksum)
    end

    function job.fileDone() end

    function job.finalize(self_job)
        self_job.result = dst_path
        return true
    end

    function job.cleanup(_self)
        vault:purgeDir(entry_preview_dir)
    end

    return job
end

function Vault:extractFileForPreview(folder_id, file_entry)
    local job, err = self:startExtractFile(folder_id, file_entry)
    if not job then
        return nil, err
    end
    local ok, run_err = runJobToEnd(job)
    if not ok then
        return nil, run_err
    end
    return job.result
end

function Vault:cleanupPreviewFile(file_path)
    local norm = Vault.normalizePath(file_path)
    if not self:isPreviewPath(norm) then
        return false
    end
    local preview_root = self:getPreviewDir()
    if norm == preview_root then
        return false
    end
    local entry_preview_dir = Vault.splitParentAndName(norm)
    if entry_preview_dir and entry_preview_dir ~= preview_root and isSameOrDescendant(entry_preview_dir, preview_root) then
        self:purgeDir(entry_preview_dir)
        local folder_preview_dir = Vault.splitParentAndName(entry_preview_dir)
        if folder_preview_dir and folder_preview_dir ~= preview_root and isSameOrDescendant(folder_preview_dir, preview_root) then
            pcall(lfs.rmdir, folder_preview_dir)
        end
        pcall(lfs.rmdir, preview_root)
        return true
    end
    os.remove(norm)
    return true
end

function Vault:cleanupFolderPreviews(folder_id)
    if not isValidFolderId(folder_id) then
        return false
    end
    local folder_preview_dir = self:getPreviewDir() .. "/" .. folder_id
    if lfs.symlinkattributes(folder_preview_dir, "mode") then
        local ok = self:purgeDir(folder_preview_dir)
        pcall(lfs.rmdir, self:getPreviewDir())
        return ok
    end
    return true
end

function Vault:cleanupAllPreviews()
    local preview_root = self:getPreviewDir()
    if lfs.symlinkattributes(preview_root, "mode") then
        return self:purgeDir(preview_root)
    end
    return true
end

function Vault:deleteHiddenFolder(folder_id)
    if not isValidFolderId(folder_id) then
        return false, "Invalid hidden folder ID"
    end
    self:cleanupFolderPreviews(folder_id)
    local entry_dir = self.vault_dir .. "/" .. folder_id
    if lfs.attributes(entry_dir, "mode") ~= "directory" then
        return false, "Hidden folder entry not found"
    end
    return self:purgeDir(entry_dir)
end

local COPY_CHUNK_SIZE = 65536

local function copyFileStream(src_path, dst_path)
    local fin, in_err = io.open(src_path, "rb")
    if not fin then
        return false, in_err
    end
    local tmp = dst_path .. ".tmp"
    local fout, out_err = io.open(tmp, "wb")
    if not fout then
        fin:close()
        return false, out_err
    end
    while true do
        local chunk = fin:read(COPY_CHUNK_SIZE)
        if not chunk then
            break
        end
        local ok_w, w_err = fout:write(chunk)
        if not ok_w then
            fin:close()
            fout:close()
            os.remove(tmp)
            return false, w_err
        end
    end
    fin:close()
    local ok_c, c_err = fout:close()
    if not ok_c then
        os.remove(tmp)
        return false, c_err
    end
    os.remove(dst_path)
    local ok_ren, ren_err = os.rename(tmp, dst_path)
    if not ok_ren then
        os.remove(tmp)
        return false, ren_err
    end
    return true
end

local function findFileInManifest(manifest, blob_id)
    for i, f in ipairs((manifest and manifest.files) or {}) do
        if f.blob_id == blob_id then
            return f, i
        end
    end
    return nil, nil
end

local function recomputeManifestTotals(manifest)
    local files = manifest.files or {}
    local dirs = manifest.dirs or {}
    local total = 0
    for _i, f in ipairs(files) do
        total = total + (tonumber(f.size) or 0)
    end
    manifest.file_count = #files
    manifest.dir_count = #dirs
    manifest.total_size = total
end

function Vault:listTargetFolders()
    local entries, err = self:listHiddenFolders()
    if err then
        return {}, err
    end
    local targets = {}
    for _i, entry in ipairs(entries) do
        if entry.entry_type == "folder" then
            local folder_name = entry.name or entry.id
            targets[#targets + 1] = {
                folder_id = entry.id,
                folder_name = folder_name,
                rel_dir = "",
                display_path = folder_name .. "/",
            }
            local seen = { [""] = true }
            local subdirs = {}
            for _j, d in ipairs(entry.dirs or {}) do
                if type(d) == "string" then
                    local nd = normalizeRelDir(d)
                    if nd ~= "" and not seen[nd] and not hasSidecarSegment(nd) then
                        seen[nd] = true
                        subdirs[#subdirs + 1] = nd
                    end
                end
            end
            table.sort(subdirs, function(a, b)
                return a:lower() < b:lower()
            end)
            for _j, nd in ipairs(subdirs) do
                targets[#targets + 1] = {
                    folder_id = entry.id,
                    folder_name = folder_name,
                    rel_dir = nd,
                    display_path = folder_name .. "/" .. nd .. "/",
                }
            end
        end
    end
    return targets, nil
end

function Vault:copyFileToFolder(src_entry_id, src_blob_id, dst_folder_id, dst_rel_dir)
    if not isValidFolderId(src_entry_id) or not isValidFolderId(src_blob_id) or not isValidFolderId(dst_folder_id) then
        return nil, "Invalid vault identifier"
    end
    local src_manifest, src_err = self:readManifest(src_entry_id)
    if not src_manifest then
        return nil, src_err
    end
    local dst_manifest, dst_err = self:readManifest(dst_folder_id)
    if not dst_manifest then
        return nil, dst_err
    end
    if dst_manifest.entry_type ~= "folder" then
        return nil, "Destination must be a folder in the vault"
    end
    local src_file = findFileInManifest(src_manifest, src_blob_id)
    if not src_file then
        return nil, "Source file not found in manifest"
    end

    local norm_dir = normalizeRelDir(dst_rel_dir or "")
    if norm_dir:find("..", 1, true) then
        return nil, "Invalid destination folder path"
    end

    local basename = select(2, Vault.splitParentAndName(src_file.rel_path))
    if not basename or basename == "" or basename == "/" or basename == "." or basename == ".." then
        return nil, "Invalid source file name"
    end

    local target_rel_path = norm_dir == "" and basename or (norm_dir .. "/" .. basename)
    dst_manifest.files = dst_manifest.files or {}
    dst_manifest.dirs = dst_manifest.dirs or {}

    for _i, existing in ipairs(dst_manifest.files) do
        if normalizeRelDir(existing.rel_path) == target_rel_path then
            return nil, "TARGET_EXISTS", target_rel_path
        end
    end

    local src_blob_path = self.vault_dir .. "/" .. src_entry_id .. "/" .. BLOBS_DIRNAME .. "/" .. src_blob_id
    if lfs.attributes(src_blob_path, "mode") ~= "file" then
        return nil, "Encrypted source blob not found"
    end

    local dst_entry_dir = self.vault_dir .. "/" .. dst_folder_id
    local dst_blobs_dir = dst_entry_dir .. "/" .. BLOBS_DIRNAME
    local ok_mk, mk_err = util.makePath(dst_blobs_dir)
    if not ok_mk then
        return nil, "Cannot create destination blobs directory: " .. tostring(mk_err)
    end

    local new_blob_id = crypto.uuid4()
    local dst_blob_path = dst_blobs_dir .. "/" .. new_blob_id
    local ok_cp, cp_err = copyFileStream(src_blob_path, dst_blob_path)
    if not ok_cp then
        return nil, "Failed to copy encrypted blob: " .. tostring(cp_err)
    end

    if norm_dir ~= "" then
        local seen_dirs = {}
        for _i, d in ipairs(dst_manifest.dirs) do
            seen_dirs[normalizeRelDir(d)] = true
        end
        local acc = ""
        for part in norm_dir:gmatch("[^/]+") do
            acc = acc == "" and part or (acc .. "/" .. part)
            if not seen_dirs[acc] then
                seen_dirs[acc] = true
                dst_manifest.dirs[#dst_manifest.dirs + 1] = acc
            end
        end
    end

    local new_file_entry = {
        rel_path = target_rel_path,
        blob_id = new_blob_id,
        size = src_file.size,
        checksum = src_file.checksum,
        mtime = src_file.mtime,
    }
    dst_manifest.files[#dst_manifest.files + 1] = new_file_entry
    recomputeManifestTotals(dst_manifest)

    local ok_w, w_err = self:writeManifest(dst_entry_dir, dst_manifest)
    if not ok_w then
        os.remove(dst_blob_path)
        return nil, w_err
    end

    return new_file_entry, dst_manifest
end

function Vault:moveFileToFolder(src_entry_id, src_blob_id, dst_folder_id, dst_rel_dir)
    if not isValidFolderId(src_entry_id) or not isValidFolderId(src_blob_id) or not isValidFolderId(dst_folder_id) then
        return nil, "Invalid vault identifier"
    end
    local src_manifest, src_err = self:readManifest(src_entry_id)
    if not src_manifest then
        return nil, src_err
    end
    local src_file = findFileInManifest(src_manifest, src_blob_id)
    if not src_file then
        return nil, "Source file not found in manifest"
    end

    local norm_dst_dir = normalizeRelDir(dst_rel_dir or "")
    local src_parent = normalizeRelDir((src_file.rel_path:match("^(.*)/[^/]+$")) or "")
    if src_entry_id == dst_folder_id and src_parent == norm_dst_dir then
        return nil, "SAME_LOCATION"
    end

    local new_file_entry, dst_manifest, conflict = self:copyFileToFolder(src_entry_id, src_blob_id, dst_folder_id, norm_dst_dir)
    if not new_file_entry then
        return nil, dst_manifest, conflict
    end

    if src_manifest.entry_type == "file" then
        local ok_del, del_err = self:deleteHiddenFolder(src_entry_id)
        if not ok_del then
            logger.warn("hidefolders: copied file into folder, but failed to remove original standalone entry:", src_entry_id, del_err)
        end
        return new_file_entry, dst_manifest
    end

    -- Re-read source manifest so same-folder moves preserve the newly added entry
    local fresh_src, fresh_err = self:readManifest(src_entry_id)
    if not fresh_src then
        logger.err("hidefolders: failed to reload source manifest after move:", src_entry_id, fresh_err)
        return new_file_entry, dst_manifest
    end
    local _removed, idx = findFileInManifest(fresh_src, src_blob_id)
    if idx then
        table.remove(fresh_src.files, idx)
        recomputeManifestTotals(fresh_src)
        local src_entry_dir = self.vault_dir .. "/" .. src_entry_id
        local ok_w, w_err = self:writeManifest(src_entry_dir, fresh_src)
        if ok_w then
            local preview_path = self:getPreviewFilePath(src_entry_id, src_file)
            if preview_path then
                self:cleanupPreviewFile(preview_path)
            end
            os.remove(src_entry_dir .. "/" .. BLOBS_DIRNAME .. "/" .. src_blob_id)
        else
            logger.err("hidefolders: failed to update source manifest after move:", src_entry_id, w_err)
        end
    end

    return new_file_entry, (src_entry_id == dst_folder_id) and fresh_src or dst_manifest
end

return Vault
