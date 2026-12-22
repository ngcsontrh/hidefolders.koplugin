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

function Vault:startHide(folder_path)
    local ok_init, init_err = self:ensureInitialized()
    if not ok_init then
        return nil, init_err
    end

    local norm_path = Vault.normalizePath(folder_path)
    if self:isProtectedPath(norm_path) then
        return nil, "This folder is protected and cannot be hidden"
    end
    if lfs.attributes(norm_path, "mode") ~= "directory" then
        return nil, "Selected path is not a valid folder"
    end

    local dirs = {}
    local files = {}
    local bytes_total = 0
    local skipped_symlinks = 0

    local function walk(abs_dir, rel_dir)
        for entry in lfs.dir(abs_dir) do
            if entry ~= "." and entry ~= ".." then
                local abs_child = abs_dir .. "/" .. entry
                local rel_child = rel_dir == "" and entry or (rel_dir .. "/" .. entry)
                local attr = lfs.symlinkattributes(abs_child)
                if not attr then
                    return false, "Cannot inspect: " .. rel_child
                elseif attr.mode == "link" then
                    skipped_symlinks = skipped_symlinks + 1
                    logger.warn("hidefolders: skipping symlink:", abs_child)
                elseif attr.mode == "directory" then
                    dirs[#dirs + 1] = rel_child
                    local ok_sub, sub_err = walk(abs_child, rel_child)
                    if not ok_sub then
                        return false, sub_err
                    end
                elseif attr.mode == "file" then
                    bytes_total = bytes_total + (tonumber(attr.size) or 0)
                    files[#files + 1] = {
                        abs_path = abs_child,
                        rel_path = rel_child,
                        mtime = attr.modification or 0,
                    }
                end
            end
        end
        return true
    end

    local ok_walk, walk_err = walk(norm_path, "")
    if not ok_walk then
        return nil, walk_err
    end

    local folder_name = select(2, Vault.splitParentAndName(norm_path))
    local folder_id = crypto.uuid4()
    local entry_dir = self.vault_dir .. "/" .. folder_id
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
        name = folder_name,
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
            id = folder_id,
            name = folder_name,
            original_path = norm_path,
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
        local ok_del, del_err = vault:purgeDir(norm_path)
        if not ok_del then
            logger.err("hidefolders: encrypted safely, but failed to delete original folder:", norm_path, del_err)
            self_job.warning = "Folder encrypted into vault, but could not remove original folder: " .. tostring(del_err)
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

function Vault:listHiddenFolders()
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

    table.sort(results, function(a, b)
        return (a.hidden_at or 0) > (b.hidden_at or 0)
    end)

    return results
end

function Vault:startRestore(folder_id, target_path_override)
    local manifest, read_err = self:readManifest(folder_id)
    if not manifest then
        return nil, read_err
    end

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

    local files = manifest.files or {}
    local bytes_total = 0
    for _i, entry in ipairs(files) do
        if type(entry.rel_path) ~= "string" or entry.rel_path:find("..", 1, true) or not isValidFolderId(entry.blob_id) then
            self:purgeDir(dest_root)
            return nil, "Corrupted file entry in manifest"
        end
        bytes_total = bytes_total + (tonumber(entry.size) or 0)
    end

    local vault = self
    local entry_dir = self.vault_dir .. "/" .. folder_id
    local blobs_dir = entry_dir .. "/" .. BLOBS_DIRNAME

    local job = newJob{
        kind = "restore",
        name = manifest.name or folder_id,
        manifest = manifest,
        files = files,
        bytes_total = bytes_total,
    }

    function job.openFile(_self, entry)
        local dst_path = dest_root .. "/" .. entry.rel_path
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
        local ok_del, del_err = vault:purgeDir(entry_dir)
        if not ok_del then
            logger.warn("hidefolders: restored folder, but failed to clean vault entry:", entry_dir, del_err)
        end
        self_job.result = dest_root
        return true
    end

    function job.cleanup(_self)
        vault:purgeDir(dest_root)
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

function Vault:deleteHiddenFolder(folder_id)
    if not isValidFolderId(folder_id) then
        return false, "Invalid hidden folder ID"
    end
    local entry_dir = self.vault_dir .. "/" .. folder_id
    if lfs.attributes(entry_dir, "mode") ~= "directory" then
        return false, "Hidden folder entry not found"
    end
    return self:purgeDir(entry_dir)
end

return Vault
