local ButtonDialog = require("ui/widget/buttondialog")
local ConfirmBox = require("ui/widget/confirmbox")
local DataStorage = require("datastorage")
local Device = require("device")
local Dispatcher = require("dispatcher")
local DocumentRegistry = require("document/documentregistry")
local InfoMessage = require("ui/widget/infomessage")
local InputDialog = require("ui/widget/inputdialog")
local LuaSettings = require("luasettings")
local Menu = require("ui/widget/menu")
local NetworkMgr = require("ui/network/manager")
local PathChooser = require("ui/widget/pathchooser")
local UIManager = require("ui/uimanager")
local Vault = require("hidefolders_vault")
local WidgetContainer = require("ui/widget/container/widgetcontainer")
local crypto = require("hidefolders_crypto")
local Updater = require("hidefolders_updater")
local ffiUtil = require("ffi/util")
local lfs = require("libs/libkoreader-lfs")
local logger = require("logger")
local _ = require("gettext")

local T = ffiUtil.template
local Screen = Device.screen

local STEP_BUDGET = 0.3
local STEP_DELAY = 0.05
local PROGRESS_INTERVAL = 2
local VAULT_SCHEMA_VERSION = 3

local function showInfo(text, timeout)
    UIManager:show(InfoMessage:new{ text = text, timeout = timeout })
end

local function formatSize(bytes)
    bytes = tonumber(bytes) or 0
    if bytes < 1024 then
        return string.format("%d B", bytes)
    elseif bytes < 1024 * 1024 then
        return string.format("%.1f KB", bytes / 1024)
    elseif bytes < 1024 * 1024 * 1024 then
        return string.format("%.2f MB", bytes / (1024 * 1024))
    else
        return string.format("%.2f GB", bytes / (1024 * 1024 * 1024))
    end
end

local function formatTimestamp(ts)
    ts = tonumber(ts)
    if not ts or ts <= 0 then
        return _("Unknown")
    end
    return os.date("%Y-%m-%d %H:%M", ts)
end

local function trim(value)
    if type(value) ~= "string" then
        return ""
    end
    return value:gsub("^%s+", ""):gsub("%s+$", "")
end

local HideFolders = WidgetContainer:extend{
    name = "hidefolders",
    is_doc_only = false,
}

function HideFolders:onDispatcherRegisterActions()
    Dispatcher:registerAction("hidefolders_view", {
        category = "none",
        event = "HideFoldersView",
        title = _("Hide Folders: view vault"),
        general = true,
    })
end

function HideFolders:onHideFoldersView()
    self:withPinCheck(_("Enter PIN to view vault"), function()
        self:showHiddenFoldersMenu()
    end)
    return true
end

function HideFolders:init()
    self.settings_path = DataStorage:getSettingsDir() .. "/hidefolders.lua"
    self.settings = LuaSettings:open(self.settings_path)
    self.vault = Vault:new()
    self:migrateVaultIfNeeded()
    self.hidden_menu = nil
    self.hidden_contents_menu = nil
    self.active_job = nil
    self.plugin_path = self:getPluginPath()
    self.update_checking = false
    self.auto_update_check = function()
        self:checkForUpdate(true)
    end

    if not (self.ui and self.ui.document) then
        self.vault:cleanupAllPreviews()
    end

    self:onDispatcherRegisterActions()

    if self.ui and self.ui.menu then
        self.ui.menu:registerToMainMenu(self)
    end

    if self.ui and type(self.ui.addFileDialogButtons) == "function" then
        self.ui:addFileDialogButtons("hidefolders_hide", function(file, is_file)
            if not file or self.vault:isProtectedPath(file) then
                return nil
            end
            return {
                {
                    text = is_file and _("Hide file") or _("Hide folder"),
                    callback = function()
                        local chooser = self:getFileChooser()
                        local file_dialog = (chooser and chooser.file_dialog) or self.ui.file_dialog
                        if file_dialog then
                            UIManager:close(file_dialog)
                        end
                        self:confirmHideItem(file, is_file)
                    end,
                },
            }
        end)
    end

    if self.settings:readSetting("check_updates_on_start") == true then
        UIManager:scheduleIn(5, self.auto_update_check)
    end
end

function HideFolders:onFlushSettings()
    if self.settings then
        self.settings:flush()
    end
end

function HideFolders:migrateVaultIfNeeded()
    if not self.settings or not self.vault then
        return
    end
    local current = tonumber(self.settings:readSetting("vault_schema_version")) or 0
    if current >= VAULT_SCHEMA_VERSION then
        return
    end
    local migrated, failed, err = self.vault:migrateManifests()
    if err then
        logger.warn("hidefolders: vault migration skipped:", err)
        return
    end
    if migrated > 0 then
        logger.info("hidefolders: migrated legacy vault manifests:", migrated)
    end
    if failed == 0 then
        self.settings:saveSetting("vault_schema_version", VAULT_SCHEMA_VERSION)
        self.settings:flush()
    end
end

function HideFolders:onCloseDocument()
    local doc_file = self.ui and self.ui.document and self.ui.document.file
    if doc_file and self.vault and self.vault:isPreviewPath(doc_file) then
        pcall(function()
            local ReadHistory = require("readhistory")
            ReadHistory:removeItemByPath(doc_file)
        end)
        self.vault:cleanupPreviewFile(doc_file)
    end
end

function HideFolders:onCloseWidget()
    if self.auto_update_check then
        UIManager:unschedule(self.auto_update_check)
    end
    if self.active_job_stop then
        self.active_job_stop()
    end
    if self.hidden_contents_menu then
        UIManager:close(self.hidden_contents_menu)
        self.hidden_contents_menu = nil
    end
    if self.hidden_menu then
        UIManager:close(self.hidden_menu)
        self.hidden_menu = nil
    end
    if self.ui and type(self.ui.removeFileDialogButtons) == "function" then
        self.ui:removeFileDialogButtons("hidefolders_hide")
    end
end

function HideFolders:hasPin()
    local salt = self.settings:readSetting("pin_salt")
    local hash = self.settings:readSetting("pin_hash")
    return type(salt) == "string" and salt ~= "" and type(hash) == "string" and hash ~= ""
end

function HideFolders:setPin(pin)
    local salt_hex = crypto.binToHex(crypto.randomBytes(16))
    self.settings:saveSetting("pin_salt", salt_hex)
    self.settings:saveSetting("pin_hash", crypto.hashPin(pin, salt_hex))
    self.settings:flush()
end

function HideFolders:clearPin()
    self.settings:delSetting("pin_salt")
    self.settings:delSetting("pin_hash")
    self.settings:flush()
end

function HideFolders:getPluginPath()
    if type(self.path) == "string" and self.path ~= "" then
        return self.path
    end
    local source = debug.getinfo(1, "S").source
    if type(source) == "string" then
        local main_path = source:gsub("^@", "")
        local plugin_path = main_path:match("^(.*[/\\])[^/\\]+$")
        if plugin_path then
            return plugin_path:gsub("[/\\]$", "")
        end
    end
    local candidates = {
        DataStorage:getDataDir() .. "/plugins/hidefolders.koplugin",
        "plugins/hidefolders.koplugin",
    }
    local extra = G_reader_settings:readSetting("extra_plugin_paths")
    if type(extra) == "string" then
        extra = { extra }
    elseif type(extra) ~= "table" then
        extra = {}
    end
    for i = #extra, 1, -1 do
        candidates[#candidates + 1] = extra[i] .. "/hidefolders.koplugin"
    end
    for __, path in ipairs(candidates) do
        if lfs.attributes(path, "mode") == "directory" then
            return path
        end
    end
    return DataStorage:getDataDir() .. "/plugins/hidefolders.koplugin"
end

function HideFolders:toggleAutoUpdateCheck()
    local enabled = self.settings:readSetting("check_updates_on_start") == true
    self.settings:saveSetting("check_updates_on_start", not enabled)
    self.settings:flush()
    showInfo(enabled and _("Automatic update checks disabled.") or _("Automatic update checks enabled."), 2)
end

function HideFolders:checkForUpdate(is_background)
    if self.update_checking then
        if not is_background then
            showInfo(_("An update check is already running."), 2)
        end
        return
    end
    self.update_checking = true
    local progress
    if not is_background then
        progress = InfoMessage:new{
            text = _("Checking for Hide Folders updates…"),
            dismissable = false,
        }
        UIManager:show(progress)
        UIManager:forceRePaint()
    end
    NetworkMgr:runWhenOnline(function()
        local function finishCheck()
            self.update_checking = false
            if progress then
                UIManager:close(progress)
                progress = nil
            end
        end

        local release, err = Updater.checkLatest()
        if not release then
            finishCheck()
            if not is_background then
                showInfo(T(_("Could not check for updates:\n%1"), tostring(err)), 4)
            end
            return
        end

        local current = Updater.readInstalledVersion(self.plugin_path) or "1.3.0"
        local comparison = Updater.compareVersions(current, release.tag)
        if comparison == nil then
            finishCheck()
            if not is_background then
                showInfo(T(_("Could not compare versions:\nCurrent: %1\nLatest: %2"), current, release.tag), 4)
            end
            return
        end

        local sha_mismatch = false
        if comparison == 0 then
            local matches, checksum_err = Updater.isInstalledReleaseUpToDate(self.plugin_path, release)
            finishCheck()
            if matches == nil then
                if not is_background then
                    showInfo(T(_("Could not verify release checksum:\n%1"), tostring(checksum_err)), 4)
                end
                return
            end
            if matches then
                if not is_background then
                    showInfo(T(_("Hide Folders is up to date.\nCurrent version: %1"), current), 3)
                end
                return
            end
            sha_mismatch = true
        elseif comparison > 0 then
            finishCheck()
            if not is_background then
                showInfo(T(_("Hide Folders is up to date.\nCurrent version: %1"), current), 3)
            end
            return
        else
            finishCheck()
        end

        local notes = trim(release.body)
        local text
        if sha_mismatch then
            text = T(
                _("An updated build for Hide Folders %1 is available (SHA-256 differs from GitHub)."),
                release.tag
            )
        else
            text = T(
                _("A new Hide Folders version is available:\nCurrent: %1\nLatest: %2"),
                current,
                release.tag
            )
        end
        if notes ~= "" then
            text = text .. "\n\n" .. notes
        end
        UIManager:show(ConfirmBox:new{
            text = text,
            ok_text = _("Update"),
            ok_callback = function()
                self:updatePlugin(release)
            end,
        })
    end)
end

function HideFolders:updatePlugin(release)
    if self.update_checking then
        showInfo(_("Another update operation is running."), 2)
        return
    end
    self.update_checking = true
    NetworkMgr:runWhenOnline(function()
        local progress = InfoMessage:new{
            text = T(_("Downloading and installing Hide Folders %1…"), release.tag),
            dismissable = false,
        }
        UIManager:show(progress)
        UIManager:forceRePaint()

        local ok, err = Updater.downloadAndInstall(self.plugin_path, release)
        UIManager:close(progress)
        self.update_checking = false
        if not ok then
            showInfo(T(_("Could not update Hide Folders:\n%1"), tostring(err)), 5)
            return
        end
        UIManager:askForRestart(T(
            _("Hide Folders %1 has been updated.\n\nKOReader needs to restart to use the new version."),
            release.tag
        ))
    end)
end

function HideFolders:verifyPin(pin)
    return crypto.verifyPin(
        pin,
        self.settings:readSetting("pin_salt"),
        self.settings:readSetting("pin_hash")
    )
end

function HideFolders:promptPin(title, hint, ok_text, on_submit)
    local dialog
    dialog = InputDialog:new{
        title = title,
        input = "",
        input_hint = hint,
        text_type = "password",
        buttons = {
            {
                {
                    text = _("Cancel"),
                    id = "close",
                    callback = function()
                        UIManager:close(dialog)
                    end,
                },
                {
                    text = ok_text,
                    is_enter_default = true,
                    callback = function()
                        local pin = dialog:getInputText()
                        UIManager:close(dialog)
                        on_submit(pin)
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
    dialog:onShowKeyboard()
end

function HideFolders:promptPinVerify(title, on_success)
    self:promptPin(title or _("Enter PIN"), _("PIN"), _("OK"), function(pin)
        if self:verifyPin(pin) then
            on_success()
        else
            showInfo(_("Incorrect PIN."))
        end
    end)
end

function HideFolders:withPinCheck(title, on_success)
    if self:hasPin() then
        self:promptPinVerify(title, on_success)
    else
        on_success()
    end
end

function HideFolders:promptSetPin()
    self:promptPin(_("Set new PIN"), _("At least 4 characters"), _("Next"), function(pin)
        if not pin or #pin < 4 then
            showInfo(_("PIN must be at least 4 characters."))
            return
        end
        self:promptConfirmNewPin(pin)
    end)
end

function HideFolders:promptConfirmNewPin(first_pin)
    self:promptPin(_("Confirm new PIN"), _("Re-enter PIN"), _("Save"), function(pin)
        if pin ~= first_pin then
            showInfo(_("PINs do not match."))
            return
        end
        self:setPin(pin)
        showInfo(_("PIN lock saved."))
    end)
end

function HideFolders:buildPinSubMenu()
    if self:hasPin() then
        return {
            {
                text = _("Change PIN"),
                callback = function()
                    self:promptPinVerify(_("Enter current PIN"), function()
                        self:promptSetPin()
                    end)
                end,
            },
            {
                text = _("Remove PIN"),
                callback = function()
                    self:promptPinVerify(_("Enter current PIN"), function()
                        self:clearPin()
                        showInfo(_("PIN lock removed."))
                    end)
                end,
            },
        }
    end
    return {
        {
            text = _("Set PIN"),
            callback = function()
                self:promptSetPin()
            end,
        },
    }
end

local VAULT_SORT_OPTIONS = {
    { id = "hidden_at_desc", label = _("Newest hidden first") },
    { id = "hidden_at_asc", label = _("Oldest hidden first") },
    { id = "name_asc", label = _("Name (A–Z)") },
    { id = "name_desc", label = _("Name (Z–A)") },
    { id = "size_desc", label = _("Size (largest first)") },
    { id = "size_asc", label = _("Size (smallest first)") },
}

function HideFolders:getVaultSortOptions()
    local sort_by = (self.settings and self.settings:readSetting("vault_sort_by")) or "hidden_at_desc"
    local valid = false
    for _i, opt in ipairs(VAULT_SORT_OPTIONS) do
        if opt.id == sort_by then
            valid = true
            break
        end
    end
    if not valid then
        sort_by = "hidden_at_desc"
    end
    return {
        sort_by = sort_by,
        folders_first = self.settings and self.settings:readSetting("vault_folders_first") == true,
    }
end

function HideFolders:setVaultSortBy(sort_by)
    self.settings:saveSetting("vault_sort_by", sort_by)
    self.settings:flush()
    if self.hidden_menu then
        self:refreshHiddenFoldersMenu()
    end
end

function HideFolders:toggleVaultFoldersFirst()
    local current = self.settings:readSetting("vault_folders_first") == true
    self.settings:saveSetting("vault_folders_first", not current)
    self.settings:flush()
    if self.hidden_menu then
        self:refreshHiddenFoldersMenu()
    end
end

function HideFolders:buildSortSubMenu()
    local items = {}
    for _i, opt in ipairs(VAULT_SORT_OPTIONS) do
        local sort_id = opt.id
        items[#items + 1] = {
            text = opt.label,
            radio = true,
            checked_func = function()
                return self:getVaultSortOptions().sort_by == sort_id
            end,
            callback = function()
                self:setVaultSortBy(sort_id)
            end,
        }
    end
    items[#items].separator = true
    items[#items + 1] = {
        text = _("Folders first"),
        checked_func = function()
            return self:getVaultSortOptions().folders_first
        end,
        callback = function()
            self:toggleVaultFoldersFirst()
        end,
    }
    return items
end

function HideFolders:addToMainMenu(menu_items)
    menu_items.hide_folders = {
        text = _("Hide Folders"),
        sorting_hint = "more_tools",
        sub_item_table = {
            {
                text = _("View vault"),
                callback = function()
                    self:withPinCheck(_("Enter PIN to view vault"), function()
                        self:showHiddenFoldersMenu()
                    end)
                end,
            },
            {
                text = _("Hide a folder..."),
                callback = function()
                    self:openFolderPicker()
                end,
            },
            {
                text = _("Hide a file..."),
                callback = function()
                    self:openFilePicker()
                end,
            },
            {
                text = _("Sort vault"),
                sub_item_table_func = function()
                    return self:buildSortSubMenu()
                end,
            },
            {
                text = _("PIN lock"),
                sub_item_table_func = function()
                    return self:buildPinSubMenu()
                end,
            },
            {
                text = _("Check for update"),
                callback = function()
                    self:checkForUpdate(false)
                end,
            },
            {
                text = _("Automatic update check"),
                checked_func = function()
                    return self.settings:readSetting("check_updates_on_start") == true
                end,
                callback = function()
                    self:toggleAutoUpdateCheck()
                end,
            },
        },
    }
end

function HideFolders:getFileChooser()
    if self.ui and self.ui.file_chooser then
        return self.ui.file_chooser
    end
    local ok, FileManager = pcall(require, "apps/filemanager/filemanager")
    if ok and FileManager and FileManager.instance and FileManager.instance.file_chooser then
        return FileManager.instance.file_chooser
    end
    return nil
end

function HideFolders:refreshFileManager()
    local chooser = self:getFileChooser()
    if not chooser then
        return
    end
    local cur = Vault.normalizePath(chooser.path or "")
    if cur ~= "" and lfs.attributes(cur, "mode") ~= "directory" then
        local parent = cur
        while parent ~= "/" and lfs.attributes(parent, "mode") ~= "directory" do
            parent = Vault.splitParentAndName(parent)
        end
        chooser:changeToPath(parent)
    elseif type(chooser.refreshPath) == "function" then
        chooser:refreshPath()
    end
end

function HideFolders:openFolderPicker()
    local chooser = self:getFileChooser()
    local initial_path = (chooser and chooser.path) or DataStorage:getDataDir()
    UIManager:show(PathChooser:new{
        title = _("Select folder to hide"),
        select_directory = true,
        select_file = false,
        show_files = false,
        path = initial_path,
        onConfirm = function(path)
            self:confirmHideItem(path, false)
        end,
    })
end

function HideFolders:openFilePicker()
    local chooser = self:getFileChooser()
    local initial_path = (chooser and chooser.path) or DataStorage:getDataDir()
    UIManager:show(PathChooser:new{
        title = _("Select file to hide"),
        select_directory = false,
        select_file = true,
        show_files = true,
        show_unsupported = true,
        path = initial_path,
        onConfirm = function(path)
            self:confirmHideItem(path, true)
        end,
    })
end

function HideFolders:confirmHideItem(target_path, is_file)
    local norm = Vault.normalizePath(target_path)
    if is_file == nil then
        is_file = lfs.symlinkattributes(norm, "mode") == "file"
    end
    if self.vault:isProtectedPath(norm) then
        showInfo(is_file and _("This file is protected and cannot be hidden.") or _("This folder is protected and cannot be hidden."))
        return
    end

    local item_name = select(2, Vault.splitParentAndName(norm))
    local text
    if is_file then
        text = T(
            _("Hide file \"%1\"?\n\nIt will be scrambled and renamed to UUIDv4 so it cannot be opened directly.\n\nPath: %2"),
            item_name,
            norm
        )
    else
        text = T(
            _("Hide folder \"%1\"?\n\nAll files inside will be scrambled and renamed to UUIDv4 so they cannot be opened directly.\n\nPath: %2"),
            item_name,
            norm
        )
    end
    UIManager:show(ConfirmBox:new{
        text = text,
        ok_text = _("Hide"),
        ok_callback = function()
            self:startHideJob(norm, is_file)
        end,
    })
end

function HideFolders:confirmHideFolder(folder_path)
    self:confirmHideItem(folder_path, false)
end

function HideFolders:isBusy()
    if self.active_job then
        showInfo(_("Another hide/restore operation is still running."), 2)
        return true
    end
    return false
end

local function progressText(job, action_text)
    local pct = math.floor(job:fraction() * 100)
    local size_line = ""
    if job.bytes_total > 0 then
        size_line = T("\n%1 / %2", formatSize(job.bytes_done), formatSize(job.bytes_total))
    end
    return T(
        _("%1\nFiles: %2 / %3 (%4%)%5\n\nTap to cancel."),
        action_text,
        job.files_done,
        #job.files,
        pct,
        size_line
    )
end

function HideFolders:runJob(job, opts)
    self.active_job = job
    local state = { msg = nil, last_update = nil, paused = false, stopped = false }
    local step_fn, showProgress

    local function closeMsg()
        if state.msg then
            state.msg.dismiss_callback = nil
            UIManager:close(state.msg)
            state.msg = nil
        end
    end

    local function stop()
        state.stopped = true
        closeMsg()
        UIManager:unschedule(step_fn)
        if self.active_job == job then
            self.active_job = nil
            self.active_job_stop = nil
        end
    end

    self.active_job_stop = function()
        job:cancel()
        stop()
    end

    local function askStop()
        state.msg = nil
        state.paused = true
        UIManager:show(ConfirmBox:new{
            text = opts.stop_text,
            ok_text = _("Stop"),
            cancel_text = _("Continue"),
            dismissable = false,
            ok_callback = function()
                job:cancel()
                stop()
                if opts.on_cancel then
                    opts.on_cancel()
                end
            end,
            cancel_callback = function()
                if state.stopped then
                    return
                end
                state.paused = false
                showProgress(true)
                UIManager:scheduleIn(STEP_DELAY, step_fn)
            end,
        })
    end

    showProgress = function(force)
        local now = os.time()
        if not force and state.last_update and now - state.last_update < PROGRESS_INTERVAL then
            return
        end
        state.last_update = now
        local old = state.msg
        local msg = InfoMessage:new{
            text = progressText(job, opts.action_text),
            dismiss_callback = askStop,
        }
        state.msg = msg
        UIManager:show(msg)
        if old then
            old.dismiss_callback = nil
            UIManager:close(old)
        end
    end

    step_fn = function()
        if state.stopped or state.paused then
            return
        end
        local ok, done, err = pcall(job.step, job, STEP_BUDGET)
        if not ok then
            logger.err("hidefolders: job step crashed:", done)
            err = tostring(done)
            done = nil
            pcall(job.cancel, job)
        end
        if done == nil then
            stop()
            opts.on_error(err)
            return
        end
        if done then
            stop()
            opts.on_done(job)
            return
        end
        showProgress(false)
        UIManager:scheduleIn(STEP_DELAY, step_fn)
    end

    showProgress(true)
    UIManager:scheduleIn(STEP_DELAY, step_fn)
end

function HideFolders:startHideJob(norm, is_file)
    if self:isBusy() then
        return
    end
    local job, start_err = self.vault:startHide(norm)
    if not job then
        showInfo(T(is_file and _("Failed to hide file:\n%1") or _("Failed to hide folder:\n%1"), tostring(start_err)))
        return
    end
    local job_is_file = job.entry_type == "file"
    self:runJob(job, {
        action_text = T(_("Hiding \"%1\"..."), job.name),
        stop_text = job_is_file
            and _("Stop hiding?\n\nThe file will be left unchanged.")
            or _("Stop hiding?\n\nThe folder will be left unchanged."),
        on_cancel = function()
            showInfo(
                job_is_file
                    and _("Hiding cancelled. The file was not changed.")
                    or _("Hiding cancelled. The folder was not changed."),
                3
            )
        end,
        on_error = function(err)
            self:refreshFileManager()
            showInfo(T(job_is_file and _("Failed to hide file:\n%1") or _("Failed to hide folder:\n%1"), tostring(err)))
        end,
        on_done = function(done_job)
            local manifest = done_job.result
            self:refreshFileManager()
            if done_job.warning then
                if job_is_file then
                    showInfo(T(
                        _("File encrypted (%1), with warning:\n%2"),
                        formatSize(manifest.total_size),
                        tostring(done_job.warning)
                    ))
                else
                    showInfo(T(
                        _("Folder encrypted (%1 files, %2), with warning:\n%3"),
                        manifest.file_count,
                        formatSize(manifest.total_size),
                        tostring(done_job.warning)
                    ))
                end
                return
            end
            if job_is_file then
                showInfo(T(
                    _("Hidden \"%1\".\nSize: %2"),
                    manifest.name,
                    formatSize(manifest.total_size)
                ))
                return
            end
            local extra = ""
            if manifest.skipped_symlinks and manifest.skipped_symlinks > 0 then
                extra = T(_("\nSkipped symlinks: %1"), manifest.skipped_symlinks)
            end
            showInfo(T(
                _("Hidden \"%1\".\nFiles: %2\nTotal size: %3%4"),
                manifest.name,
                manifest.file_count,
                formatSize(manifest.total_size),
                extra
            ))
        end,
    })
end

local function getParentRelDir(rel_dir)
    if type(rel_dir) ~= "string" or rel_dir == "" then
        return ""
    end
    local parent = rel_dir:match("^(.*)/[^/]+$")
    return parent or ""
end

local function invokeMenuSelect(menu, item)
    if not item or item.select_enabled == false then
        return true
    end
    if item.select_enabled_func and not item.select_enabled_func() then
        return true
    end
    menu:onMenuChoice(item)
    return true
end

local function invokeMenuHold(_menu, item)
    if item and type(item.hold_callback) == "function" then
        item.hold_callback()
    end
    return true
end

function HideFolders:buildHiddenFolderItems()
    local folders, list_err = self.vault:listHiddenFolders(self:getVaultSortOptions())
    if list_err then
        return {}, list_err
    end

    local items = {}
    for _i, entry in ipairs(folders) do
        if entry.entry_type == "file" then
            local file_entry = entry.files and entry.files[1]
            items[#items + 1] = {
                text = T(
                    _("%1  (file, %2)"),
                    entry.name or entry.id,
                    formatSize(entry.total_size or 0)
                ),
                mandatory = formatTimestamp(entry.hidden_at),
                callback = function()
                    if file_entry then
                        self:openHiddenFile(entry, file_entry)
                    else
                        showInfo(_("Hidden file entry is corrupted."))
                    end
                end,
                hold_callback = function()
                    self:showFolderActionsDialog(entry)
                end,
            }
        else
            items[#items + 1] = {
                text = T(
                    _("%1  (%2 files, %3)"),
                    entry.name or entry.id,
                    entry.file_count or 0,
                    formatSize(entry.total_size or 0)
                ),
                mandatory = formatTimestamp(entry.hidden_at),
                callback = function()
                    self:showHiddenFolderContentsMenu(entry, "")
                end,
                hold_callback = function()
                    self:showFolderActionsDialog(entry)
                end,
            }
        end
    end
    return items, nil
end

function HideFolders:refreshHiddenFoldersMenu()
    if not self.hidden_menu then
        return
    end
    local items, list_err = self:buildHiddenFolderItems()
    if list_err then
        showInfo(T(_("Error reading vault:\n%1"), tostring(list_err)))
        return
    end
    self.hidden_menu:switchItemTable(T(_("Vault (%1)"), #items), items)
    if #items == 0 then
        showInfo(_("Vault is empty."), 2)
    end
end

function HideFolders:showHiddenFoldersMenu()
    local items, list_err = self:buildHiddenFolderItems()
    if list_err then
        showInfo(T(_("Error reading vault:\n%1"), tostring(list_err)))
        return
    end
    if #items == 0 then
        showInfo(_("Vault is empty."))
        return
    end

    local menu
    menu = Menu:new{
        title = T(_("Vault (%1)"), #items),
        subtitle = _("Tap to open or browse · Hold to restore or delete"),
        item_table = items,
        is_borderless = true,
        is_popout = false,
        title_bar_fm_style = true,
        width = Screen:getWidth(),
        height = Screen:getHeight(),
        onMenuSelect = invokeMenuSelect,
        onMenuHold = invokeMenuHold,
        close_callback = function()
            if self.hidden_menu == menu then
                self.hidden_menu = nil
            end
        end,
    }
    self.hidden_menu = menu
    UIManager:show(menu)
end

function HideFolders:buildHiddenFolderContentItems(entry, rel_dir)
    local cur = rel_dir or ""
    local listing = Vault.listManifestDirectory(entry, cur)
    local items = {}

    if cur ~= "" then
        local parent_rel = getParentRelDir(cur)
        items[#items + 1] = {
            text = "..",
            mandatory = _("Up"),
            callback = function()
                self:showHiddenFolderContentsMenu(entry, parent_rel)
            end,
        }
    end

    for _i, dir in ipairs(listing.dirs) do
        items[#items + 1] = {
            text = dir.name .. "/",
            mandatory = T(_("%1 files"), dir.file_count),
            callback = function()
                self:showHiddenFolderContentsMenu(entry, dir.rel_path)
            end,
        }
    end

    for _i, file_entry in ipairs(listing.files) do
        items[#items + 1] = {
            text = file_entry.name,
            mandatory = formatSize(file_entry.size),
            callback = function()
                self:openHiddenFile(entry, file_entry)
            end,
            hold_callback = function()
                self:showFileActionsDialog(entry, file_entry)
            end,
        }
    end

    return items, listing
end

function HideFolders:showHiddenFolderContentsMenu(entry, rel_dir)
    local cur = rel_dir or ""
    local items, listing = self:buildHiddenFolderContentItems(entry, cur)
    if cur == "" and #listing.dirs == 0 and #listing.files == 0 then
        showInfo(_("This hidden folder is empty."), 2)
        return
    end

    local folder_name = entry.name or entry.id
    local title
    if cur == "" then
        title = T(_("%1 (%2 files)"), folder_name, entry.file_count or 0)
    else
        title = folder_name .. "/" .. cur
    end
    local subtitle = _("Tap file to read · Hold file for details")
    local paths = cur == "" and { entry.id } or { entry.id, cur }

    if self.hidden_contents_menu then
        self.hidden_contents_menu._hf_entry = entry
        self.hidden_contents_menu._hf_rel_dir = cur
        self.hidden_contents_menu.paths = paths
        self.hidden_contents_menu:switchItemTable(title, items, nil, nil, subtitle)
        return
    end

    local menu
    menu = Menu:new{
        title = title,
        subtitle = subtitle,
        item_table = items,
        is_borderless = true,
        is_popout = false,
        title_bar_fm_style = true,
        width = Screen:getWidth(),
        height = Screen:getHeight(),
        onMenuSelect = invokeMenuSelect,
        onMenuHold = invokeMenuHold,
        onReturn = function(self_menu)
            local active_dir = self_menu._hf_rel_dir or ""
            local active_entry = self_menu._hf_entry or entry
            if active_dir ~= "" then
                self:showHiddenFolderContentsMenu(active_entry, getParentRelDir(active_dir))
            else
                self_menu:onCloseAllMenus()
            end
        end,
        close_callback = function()
            if self.hidden_contents_menu == menu then
                self.hidden_contents_menu = nil
            end
        end,
    }
    menu._hf_entry = entry
    menu._hf_rel_dir = cur
    menu.paths = paths
    if menu.page_return_arrow then
        menu.page_return_arrow:showHide(true)
        menu.page_return_arrow:enableDisable(true)
    end
    self.hidden_contents_menu = menu
    UIManager:show(menu)
end

function HideFolders:transferHiddenFile(src_entry, src_file, target, mode)
    if self:isBusy() then
        return
    end
    local is_move = mode == "move"
    local file_name = src_file.name or select(2, Vault.splitParentAndName(src_file.rel_path or "")) or ""
    local ok_res, err_or_manifest, conflict
    if is_move then
        ok_res, err_or_manifest, conflict = self.vault:moveFileToFolder(src_entry.id, src_file.blob_id, target.folder_id, target.rel_dir)
    else
        ok_res, err_or_manifest, conflict = self.vault:copyFileToFolder(src_entry.id, src_file.blob_id, target.folder_id, target.rel_dir)
    end

    if not ok_res then
        if err_or_manifest == "TARGET_EXISTS" then
            showInfo(T(_("A file already exists at \"%1\" in \"%2\"."), tostring(conflict), target.display_path), 4)
        elseif err_or_manifest == "SAME_LOCATION" then
            showInfo(_("File is already in that folder."), 2)
        else
            showInfo(T(
                is_move and _("Failed to move file:\n%1") or _("Failed to copy file:\n%1"),
                tostring(err_or_manifest)
            ), 4)
        end
        return
    end

    self:refreshHiddenFoldersMenu()
    if self.hidden_contents_menu and self.hidden_contents_menu._hf_entry then
        local active_id = self.hidden_contents_menu._hf_entry.id
        local active_dir = self.hidden_contents_menu._hf_rel_dir or ""
        local refreshed = self.vault:readManifest(active_id)
        if refreshed then
            self:showHiddenFolderContentsMenu(refreshed, active_dir)
        else
            UIManager:close(self.hidden_contents_menu)
            self.hidden_contents_menu = nil
        end
    end

    showInfo(T(
        is_move and _("Moved \"%1\" to \"%2\".") or _("Copied \"%1\" to \"%2\"."),
        file_name,
        target.display_path
    ), 2)
end

function HideFolders:openVaultFolderPicker(src_entry, src_file, mode)
    local targets, list_err = self.vault:listTargetFolders()
    if list_err then
        showInfo(T(_("Error reading vault:\n%1"), tostring(list_err)))
        return
    end
    local is_move = mode == "move"
    local src_parent = (src_file.rel_path and src_file.rel_path:match("^(.*)/[^/]+$")) or ""
    local items = {}
    local picker_menu
    for _i, target in ipairs(targets) do
        local is_same = (src_entry.id == target.folder_id and src_parent == target.rel_dir)
        if not (is_move and is_same) then
            items[#items + 1] = {
                text = target.display_path,
                callback = function()
                    if picker_menu then
                        UIManager:close(picker_menu)
                        picker_menu = nil
                    end
                    self:transferHiddenFile(src_entry, src_file, target, mode)
                end,
            }
        end
    end
    if #items == 0 then
        showInfo(
            is_move
                and _("No other folders in vault. Hide a folder first.")
                or _("No folders in vault. Hide a folder first."),
            3
        )
        return
    end

    local file_name = src_file.name or select(2, Vault.splitParentAndName(src_file.rel_path or "")) or ""
    picker_menu = Menu:new{
        title = T(is_move and _("Move \"%1\" to…") or _("Copy \"%1\" to…"), file_name),
        subtitle = _("Tap a destination folder"),
        item_table = items,
        is_borderless = true,
        is_popout = false,
        title_bar_fm_style = true,
        width = Screen:getWidth(),
        height = Screen:getHeight(),
        onMenuSelect = invokeMenuSelect,
    }
    UIManager:show(picker_menu)
end

function HideFolders:showFileActionsDialog(entry, file_entry)
    local dialog
    dialog = ButtonDialog:new{
        title = T(
            _("File: %1\nPath: %2\nSize: %3\nModified: %4"),
            file_entry.name or "",
            file_entry.rel_path or "",
            formatSize(file_entry.size or 0),
            formatTimestamp(file_entry.mtime)
        ),
        buttons = {
            {
                {
                    text = _("Open"),
                    callback = function()
                        UIManager:close(dialog)
                        self:openHiddenFile(entry, file_entry)
                    end,
                },
            },
            {
                {
                    text = _("Move to folder…"),
                    callback = function()
                        UIManager:close(dialog)
                        self:openVaultFolderPicker(entry, file_entry, "move")
                    end,
                },
                {
                    text = _("Copy to folder…"),
                    callback = function()
                        UIManager:close(dialog)
                        self:openVaultFolderPicker(entry, file_entry, "copy")
                    end,
                },
            },
            {
                {
                    text = _("Cancel"),
                    callback = function()
                        UIManager:close(dialog)
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
end

function HideFolders:openHiddenFile(entry, file_entry)
    if self:isBusy() then
        return
    end
    local file_name = file_entry.name or file_entry.rel_path or ""
    local job, start_err = self.vault:startExtractFile(entry.id, file_entry)
    if not job then
        showInfo(T(_("Failed to open file:\n%1"), tostring(start_err)))
        return
    end

    self:runJob(job, {
        action_text = T(_("Opening \"%1\"..."), file_name),
        stop_text = _("Stop opening this file?"),
        on_cancel = function()
            showInfo(_("Opening cancelled."), 2)
        end,
        on_error = function(err)
            showInfo(T(_("Failed to open file:\n%1"), tostring(err)))
        end,
        on_done = function(done_job)
            local preview_path = done_job.result
            if not DocumentRegistry:hasProvider(preview_path) then
                self.vault:cleanupPreviewFile(preview_path)
                showInfo(T(_("KOReader cannot open \"%1\"."), file_name), 3)
                return
            end
            if self.hidden_contents_menu then
                UIManager:close(self.hidden_contents_menu)
                self.hidden_contents_menu = nil
            end
            if self.hidden_menu then
                UIManager:close(self.hidden_menu)
                self.hidden_menu = nil
            end
            local ReaderUI = require("apps/reader/readerui")
            ReaderUI:showReader(preview_path)
        end,
    })
end

local function buildConflictPath(existing, is_file)
    local stamp = "_restored_" .. os.date("%Y%m%d_%H%M%S")
    if is_file then
        local parent, name = Vault.splitParentAndName(existing)
        local stem, ext = name:match("^(.+)(%.[^./]+)$")
        local new_name = stem and (stem .. stamp .. ext) or (name .. stamp)
        if parent == "/" then
            return "/" .. new_name
        end
        return parent .. "/" .. new_name
    end
    return existing .. stamp
end

function HideFolders:showFolderActionsDialog(entry)
    local is_file = entry.entry_type == "file"
    local dialog
    local title
    local buttons = {}
    if is_file then
        title = T(
            _("File: %1\nOriginal path: %2\nSize: %3\nHidden at: %4\nVault UUID: %5"),
            entry.name or "",
            entry.original_path or "",
            formatSize(entry.total_size or 0),
            formatTimestamp(entry.hidden_at),
            entry.id or ""
        )
        local file_entry = entry.files and entry.files[1]
        if file_entry then
            buttons[#buttons + 1] = {
                {
                    text = _("Open"),
                    callback = function()
                        UIManager:close(dialog)
                        self:openHiddenFile(entry, file_entry)
                    end,
                },
            }
            buttons[#buttons + 1] = {
                {
                    text = _("Move to folder…"),
                    callback = function()
                        UIManager:close(dialog)
                        self:openVaultFolderPicker(entry, file_entry, "move")
                    end,
                },
                {
                    text = _("Copy to folder…"),
                    callback = function()
                        UIManager:close(dialog)
                        self:openVaultFolderPicker(entry, file_entry, "copy")
                    end,
                },
            }
        end
    else
        title = T(
            _("Folder: %1\nOriginal path: %2\nFiles: %3 (%4)\nHidden at: %5\nVault UUID: %6"),
            entry.name or "",
            entry.original_path or "",
            entry.file_count or 0,
            formatSize(entry.total_size or 0),
            formatTimestamp(entry.hidden_at),
            entry.id or ""
        )
    end
    buttons[#buttons + 1] = {
        {
            text = is_file and _("Restore file") or _("Restore folder"),
            callback = function()
                UIManager:close(dialog)
                self:confirmRestoreFolder(entry)
            end,
        },
    }
    buttons[#buttons + 1] = {
        {
            text = _("Delete permanently"),
            callback = function()
                UIManager:close(dialog)
                self:confirmDeleteHiddenFolder(entry)
            end,
        },
    }
    buttons[#buttons + 1] = {
        {
            text = _("Cancel"),
            callback = function()
                UIManager:close(dialog)
            end,
        },
    }
    dialog = ButtonDialog:new{
        title = title,
        buttons = buttons,
    }
    UIManager:show(dialog)
end

function HideFolders:showRestoreConflictDialog(entry, existing)
    local is_file = entry.entry_type == "file"
    local alt_path = buildConflictPath(existing, is_file)
    local dialog
    dialog = ButtonDialog:new{
        title = T(
            is_file
                and _("The destination already exists:\n%1\n\nRestore to a new file instead?\n%2")
                or _("The destination already exists:\n%1\n\nRestore to a new folder instead?\n%2"),
            existing,
            alt_path
        ),
        buttons = {
            {
                {
                    text = is_file and _("Restore to new file") or _("Restore to new folder"),
                    callback = function()
                        UIManager:close(dialog)
                        self:performRestore(entry, alt_path)
                    end,
                },
            },
            {
                {
                    text = _("Choose another location…"),
                    callback = function()
                        UIManager:close(dialog)
                        self:chooseRestoreLocation(entry)
                    end,
                },
            },
            {
                {
                    text = _("Cancel"),
                    callback = function()
                        UIManager:close(dialog)
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
end

function HideFolders:performRestore(entry, target_override)
    if self:isBusy() then
        return
    end
    local is_file = entry.entry_type == "file"
    local job, err, conflict_path = self.vault:startRestore(entry.id, target_override)
    if not job then
        if err == "TARGET_EXISTS" then
            self:showRestoreConflictDialog(entry, conflict_path or target_override or entry.original_path)
        else
            showInfo(T(is_file and _("Failed to restore file:\n%1") or _("Failed to restore folder:\n%1"), tostring(err)))
        end
        return
    end

    self:runJob(job, {
        action_text = T(_("Restoring \"%1\"..."), entry.name or entry.id),
        stop_text = is_file
            and _("Stop restoring?\n\nThe file stays hidden; any partial copy is removed.")
            or _("Stop restoring?\n\nThe folder stays hidden; partially restored files are removed."),
        on_cancel = function()
            self:refreshFileManager()
            showInfo(
                is_file
                    and _("Restore cancelled. The file is still hidden.")
                    or _("Restore cancelled. The folder is still hidden."),
                3
            )
        end,
        on_error = function(run_err)
            self:refreshFileManager()
            showInfo(T(is_file and _("Failed to restore file:\n%1") or _("Failed to restore folder:\n%1"), tostring(run_err)))
        end,
        on_done = function(done_job)
            self:refreshFileManager()
            self:refreshHiddenFoldersMenu()
            showInfo(T(
                _("Restored \"%1\" to:\n%2"),
                entry.name or entry.id,
                done_job.result
            ))
        end,
    })
end

-- Returns the restore destination when restoring into parent_dir: <parent_dir>/<name>.
function HideFolders:buildRestoreTarget(entry, parent_dir)
    local parent = Vault.normalizePath(parent_dir)
    if parent == "" then
        return nil
    end
    local name = entry.name
    if not name or name == "" or name == "/" then
        name = select(2, Vault.splitParentAndName(entry.original_path or ""))
    end
    if not name or name == "" or name == "/" then
        name = entry.id
    end
    if parent == "/" then
        return "/" .. name
    end
    return parent .. "/" .. name
end

-- Picks the starting directory for the restore location picker: the closest
-- existing ancestor of the original path, falling back to the File Manager path.
function HideFolders:getRestorePickerStartPath(entry)
    local parent = Vault.splitParentAndName(entry.original_path or "")
    while parent and parent ~= "/" and lfs.attributes(parent, "mode") ~= "directory" do
        parent = Vault.splitParentAndName(parent)
    end
    if parent and parent ~= "/" then
        return parent
    end
    local chooser = self:getFileChooser()
    return (chooser and chooser.path) or DataStorage:getDataDir()
end

function HideFolders:chooseRestoreLocation(entry)
    local is_file = entry.entry_type == "file"
    UIManager:show(PathChooser:new{
        title = _("Select folder to restore into"),
        select_directory = true,
        select_file = false,
        show_files = false,
        path = self:getRestorePickerStartPath(entry),
        onConfirm = function(parent_dir)
            local target = self:buildRestoreTarget(entry, parent_dir)
            if not target then
                showInfo(_("Invalid restore destination path."))
                return
            end
            if self.vault:isVaultPath(target) then
                showInfo(_("Cannot restore into the vault directory."))
                return
            end
            UIManager:show(ConfirmBox:new{
                text = T(
                    is_file
                        and _("Restore file \"%1\" to:\n%2\n\nThe file will be decrypted and verified.")
                        or _("Restore folder \"%1\" to:\n%2\n\nAll files will be decrypted and verified."),
                    entry.name or entry.id,
                    target
                ),
                ok_text = _("Restore"),
                ok_callback = function()
                    self:performRestore(entry, target)
                end,
            })
        end,
    })
end

function HideFolders:confirmRestoreFolder(entry)
    local is_file = entry.entry_type == "file"
    local dialog
    dialog = ButtonDialog:new{
        title = T(
            is_file
                and _("Restore file \"%1\"\n\nOriginal location:\n%2\n\nThe file will be decrypted and verified.")
                or _("Restore folder \"%1\"\n\nOriginal location:\n%2\n\nAll files will be decrypted and verified."),
            entry.name or entry.id,
            entry.original_path or ""
        ),
        buttons = {
            {
                {
                    text = _("Restore to original location"),
                    callback = function()
                        UIManager:close(dialog)
                        self:performRestore(entry, nil)
                    end,
                },
            },
            {
                {
                    text = _("Choose another location…"),
                    callback = function()
                        UIManager:close(dialog)
                        self:chooseRestoreLocation(entry)
                    end,
                },
            },
            {
                {
                    text = _("Cancel"),
                    callback = function()
                        UIManager:close(dialog)
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
end

function HideFolders:confirmDeleteHiddenFolder(entry)
    local is_file = entry.entry_type == "file"
    local text
    if is_file then
        text = T(
            _("Permanently delete hidden file \"%1\" (%2)?\n\nThis action CANNOT be undone."),
            entry.name or entry.id,
            formatSize(entry.total_size or 0)
        )
    else
        text = T(
            _("Permanently delete hidden folder \"%1\" (%2 files, %3)?\n\nThis action CANNOT be undone."),
            entry.name or entry.id,
            entry.file_count or 0,
            formatSize(entry.total_size or 0)
        )
    end
    UIManager:show(ConfirmBox:new{
        text = text,
        ok_text = _("Delete"),
        ok_callback = function()
            if self:isBusy() then
                return
            end
            local ok, err = self.vault:deleteHiddenFolder(entry.id)
            if not ok then
                showInfo(T(is_file and _("Failed to delete hidden file:\n%1") or _("Failed to delete hidden folder:\n%1"), tostring(err)))
                return
            end
            self:refreshHiddenFoldersMenu()
            showInfo(T(_("Deleted \"%1\" permanently."), entry.name or entry.id), 2)
        end,
    })
end

return HideFolders
