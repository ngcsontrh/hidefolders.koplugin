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

local function writeFileAll(path, data)
    local f, err = io.open(path, "wb")
    if not f then
        return nil, err
    end
    local ok, w_err = f:write(data)
    if not ok then
        f:close()
        os.remove(path)
        return nil, w_err
    end
    local ok_c, c_err = f:close()
    if not ok_c then
        os.remove(path)
        return nil, c_err
    end
    return true
end

local function isValidFolderId(folder_id)
    return type(folder_id) == "string" and folder_id:match("^[0-9a-f][0-9a-f%-]+[0-9a-f]$") ~= nil and not folder_id:find("..", 1, true)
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
    local norm = path:gsub("\\", "/")
    norm = norm:gsub("/+", "/")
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
    local default_dir = DataStorage:getDataDir() .. "/.hidefolders_vault"
    obj.vault_dir = Vault.normalizePath(vault_dir or default_dir)
    obj.data_dir = Vault.normalizePath(DataStorage:getDataDir())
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
    if key_data and #key_data == 32 then
        self.key = key_data
        return true
    end

    if key_data and #key_data ~= 32 then
        logger.err("hidefolders: vault key file has invalid length:", #key_data)
        return false, "Vault key file is corrupted"
    end

    local new_key = crypto.randomBytes(32)
    local tmp_key = self.key_path .. ".tmp"
    local ok, err = writeFileAll(tmp_key, new_key)
    if not ok then
        return false, "Cannot create vault key: " .. tostring(err)
    end
    local ok_ren, ren_err = os.rename(tmp_key, self.key_path)
    if not ok_ren then
        os.remove(tmp_key)
        return false, "Cannot finalize vault key: " .. tostring(ren_err)
    end
    self.key = new_key
    return true
end

function Vault:isProtectedPath(path)
    local norm = Vault.normalizePath(path)
    if norm == "" or norm == "/" then
        return true
    end
    -- Cannot hide data dir or any ancestor of data dir
    if self.data_dir ~= "" and isSameOrDescendant(self.data_dir, norm) then
        return true
    end
    -- Cannot hide vault dir, any ancestor of it, or anything inside it
    if isSameOrDescendant(self.vault_dir, norm) or isSameOrDescendant(norm, self.vault_dir) then
        return true
    end
    return false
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
            local full = dir_path .. "/" .. entry
            local ok, err = purgeDirLua(full)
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
    local manifest_path = entry_dir .. "/" .. MANIFEST_FILENAME
    local tmp_path = manifest_path .. ".tmp"
    local ok_w, w_err = writeFileAll(tmp_path, encrypted)
    if not ok_w then
        return false, "Cannot write manifest: " .. tostring(w_err)
    end
    os.remove(manifest_path)
    local ok_ren, ren_err = os.rename(tmp_path, manifest_path)
    if not ok_ren then
        os.remove(tmp_path)
        return false, "Cannot finalize manifest: " .. tostring(ren_err)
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
    local manifest_path = self.vault_dir .. "/" .. folder_id .. "/" .. MANIFEST_FILENAME
    local ciphertext, r_err = readFileAll(manifest_path)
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

function Vault:hideFolder(folder_path)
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

    local _, folder_name = Vault.splitParentAndName(norm_path)
    local folder_id = crypto.uuid4()
    local entry_dir = self.vault_dir .. "/" .. folder_id
    local blobs_dir = entry_dir .. "/" .. BLOBS_DIRNAME

    local ok_mk, mk_err = util.makePath(blobs_dir)
    if not ok_mk then
        self:purgeDir(entry_dir)
        return nil, "Cannot create vault entry directory: " .. tostring(mk_err)
    end

    local dirs = {}
    local files = {}
    local total_size = 0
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
                    local blob_id = crypto.uuid4()
                    local blob_path = blobs_dir .. "/" .. blob_id
                    local info, enc_err = crypto.encryptFile(abs_child, blob_path, self.key)
                    if not info then
                        return false, "Failed to encrypt " .. rel_child .. ": " .. tostring(enc_err)
                    end
                    total_size = total_size + info.size
                    files[#files + 1] = {
                        rel_path = rel_child,
                        blob_id = blob_id,
                        size = info.size,
                        sha256 = info.sha256,
                        mtime = attr.modification or 0,
                    }
                end
            end
        end
        return true
    end

    local ok_walk, walk_err = walk(norm_path, "")
    if not ok_walk then
        self:purgeDir(entry_dir)
        return nil, walk_err
    end

    local manifest = {
        version = 1,
        id = folder_id,
        name = folder_name,
        original_path = norm_path,
        hidden_at = os.time(),
        file_count = #files,
        dir_count = #dirs,
        total_size = total_size,
        skipped_symlinks = skipped_symlinks,
        dirs = dirs,
        files = files,
    }

    local ok_man, man_err = self:writeManifest(entry_dir, manifest)
    if not ok_man then
        self:purgeDir(entry_dir)
        return nil, man_err
    end

    -- Manifest is safely written and encrypted; now delete the original folder
    local ok_del, del_err = self:purgeDir(norm_path)
    if not ok_del then
        logger.err("hidefolders: encrypted safely, but failed to delete original folder:", norm_path, del_err)
        return manifest, "Folder encrypted into vault, but could not remove original folder: " .. tostring(del_err)
    end

    return manifest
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

function Vault:restoreFolder(folder_id, target_path_override)
    local manifest, read_err = self:readManifest(folder_id)
    if not manifest then
        return nil, read_err
    end

    local dest_root = Vault.normalizePath(target_path_override or manifest.original_path)
    if dest_root == "" or dest_root == "/" then
        return nil, "Invalid restore destination path"
    end

    if not target_path_override and lfs.symlinkattributes(dest_root, "mode") then
        return nil, "TARGET_EXISTS", dest_root
    end
    if target_path_override and lfs.symlinkattributes(dest_root, "mode") then
        return nil, "Restore destination already exists: " .. dest_root
    end

    local ok_root, root_err = util.makePath(dest_root)
    if not ok_root then
        return nil, "Cannot create restore folder: " .. tostring(root_err)
    end

    local dirs = manifest.dirs or {}
    for _, rel_dir in ipairs(dirs) do
        if rel_dir:find("..", 1, true) then
            self:purgeDir(dest_root)
            return nil, "Invalid directory path in manifest"
        end
        local abs_dir = dest_root .. "/" .. rel_dir
        local ok_d, d_err = util.makePath(abs_dir)
        if not ok_d then
            self:purgeDir(dest_root)
            return nil, "Cannot recreate subfolder " .. rel_dir .. ": " .. tostring(d_err)
        end
    end

    local blobs_dir = self.vault_dir .. "/" .. folder_id .. "/" .. BLOBS_DIRNAME
    local files = manifest.files or {}
    for _, entry in ipairs(files) do
        if type(entry.rel_path) ~= "string" or entry.rel_path:find("..", 1, true) or not isValidFolderId(entry.blob_id) then
            self:purgeDir(dest_root)
            return nil, "Corrupted file entry in manifest"
        end
        local dst_path = dest_root .. "/" .. entry.rel_path
        local parent_dir = Vault.splitParentAndName(dst_path)
        if lfs.attributes(parent_dir, "mode") ~= "directory" then
            local ok_p, p_err = util.makePath(parent_dir)
            if not ok_p then
                self:purgeDir(dest_root)
                return nil, "Cannot create parent directory for " .. entry.rel_path .. ": " .. tostring(p_err)
            end
        end
        local blob_path = blobs_dir .. "/" .. entry.blob_id
        local dec_info, dec_err = crypto.decryptFile(blob_path, dst_path, self.key, entry.sha256)
        if not dec_info then
            self:purgeDir(dest_root)
            return nil, "Failed to restore " .. entry.rel_path .. ": " .. tostring(dec_err)
        end
    end

    -- All files restored and verified; remove vault entry
    local entry_dir = self.vault_dir .. "/" .. folder_id
    local ok_del, del_err = self:purgeDir(entry_dir)
    if not ok_del then
        logger.warn("hidefolders: restored folder, but failed to clean vault entry:", entry_dir, del_err)
    end

    return dest_root, manifest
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
