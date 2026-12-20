--[[--
Hide Folders plugin for KOReader.

@module koplugin.HideFolders
--]]--

local ButtonDialog = require("ui/widget/buttondialog")
local ConfirmBox = require("ui/widget/confirmbox")
local DataStorage = require("datastorage")
local Device = require("device")
local Dispatcher = require("dispatcher")
local InfoMessage = require("ui/widget/infomessage")
local InputDialog = require("ui/widget/inputdialog")
local LuaSettings = require("luasettings")
local Menu = require("ui/widget/menu")
local PathChooser = require("ui/widget/pathchooser")
local UIManager = require("ui/uimanager")
local Vault = require("hidefolders_vault")
local WidgetContainer = require("ui/widget/container/widgetcontainer")
local crypto = require("hidefolders_crypto")
local ffiUtil = require("ffi/util")
local lfs = require("libs/libkoreader-lfs")
local _ = require("gettext")

local T = ffiUtil.template
local Screen = Device.screen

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

local HideFolders = WidgetContainer:extend{
    name = "hidefolders",
    is_doc_only = false,
}

function HideFolders:onDispatcherRegisterActions()
    Dispatcher:registerAction("hidefolders_view", {
        category = "none",
        event = "HideFoldersView",
        title = _("Hide Folders: view hidden folders"),
        general = true,
    })
end

function HideFolders:onHideFoldersView()
    self:withPinCheck(_("Enter PIN to view hidden folders"), function()
        self:showHiddenFoldersMenu()
    end)
    return true
end

function HideFolders:init()
    self.settings_path = DataStorage:getSettingsDir() .. "/hidefolders.lua"
    self.settings = LuaSettings:open(self.settings_path)
    self.vault = Vault:new()
    self.hidden_menu = nil

    self:onDispatcherRegisterActions()

    if self.ui and self.ui.menu then
        self.ui.menu:registerToMainMenu(self)
    end

    if self.ui and type(self.ui.addFileDialogButtons) == "function" then
        self.ui:addFileDialogButtons("hidefolders_hide", function(file, is_file)
            if is_file then
                return nil
            end
            if not file or self.vault:isProtectedPath(file) then
                return nil
            end
            return {
                {
                    text = _("Hide folder"),
                    callback = function()
                        if self.ui.file_dialog then
                            UIManager:close(self.ui.file_dialog)
                        end
                        self:confirmHideFolder(file)
                    end,
                },
            }
        end)
    end
end

function HideFolders:onFlushSettings()
    if self.settings then
        self.settings:flush()
    end
end

function HideFolders:onCloseWidget()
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
    local hash_hex = crypto.hashPin(pin, salt_hex)
    self.settings:saveSetting("pin_salt", salt_hex)
    self.settings:saveSetting("pin_hash", hash_hex)
    self.settings:flush()
end

function HideFolders:clearPin()
    self.settings:delSetting("pin_salt")
    self.settings:delSetting("pin_hash")
    self.settings:flush()
end

function HideFolders:verifyPin(pin)
    local salt_hex = self.settings:readSetting("pin_salt")
    local hash_hex = self.settings:readSetting("pin_hash")
    return crypto.verifyPin(pin, salt_hex, hash_hex)
end

function HideFolders:promptPinVerify(title, on_success)
    local dialog
    dialog = InputDialog:new{
        title = title or _("Enter PIN"),
        input = "",
        input_hint = _("PIN"),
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
                    text = _("OK"),
                    is_enter_default = true,
                    callback = function()
                        local pin = dialog:getInputText()
                        UIManager:close(dialog)
                        if self:verifyPin(pin) then
                            on_success()
                        else
                            UIManager:show(InfoMessage:new{
                                text = _("Incorrect PIN."),
                            })
                        end
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
    dialog:onShowKeyboard()
end

function HideFolders:withPinCheck(title, on_success)
    if self:hasPin() then
        self:promptPinVerify(title, on_success)
    else
        on_success()
    end
end

function HideFolders:promptSetPin()
    local dialog
    dialog = InputDialog:new{
        title = _("Set new PIN"),
        input = "",
        input_hint = _("At least 4 characters"),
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
                    text = _("Next"),
                    is_enter_default = true,
                    callback = function()
                        local pin = dialog:getInputText()
                        UIManager:close(dialog)
                        if not pin or #pin < 4 then
                            UIManager:show(InfoMessage:new{
                                text = _("PIN must be at least 4 characters."),
                            })
                            return
                        end
                        self:promptConfirmNewPin(pin)
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
    dialog:onShowKeyboard()
end

function HideFolders:promptConfirmNewPin(first_pin)
    local dialog
    dialog = InputDialog:new{
        title = _("Confirm new PIN"),
        input = "",
        input_hint = _("Re-enter PIN"),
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
                    text = _("Save"),
                    is_enter_default = true,
                    callback = function()
                        local pin = dialog:getInputText()
                        UIManager:close(dialog)
                        if pin ~= first_pin then
                            UIManager:show(InfoMessage:new{
                                text = _("PINs do not match."),
                            })
                            return
                        end
                        self:setPin(pin)
                        UIManager:show(InfoMessage:new{
                            text = _("PIN lock saved."),
                        })
                    end,
                },
            },
        },
    }
    UIManager:show(dialog)
    dialog:onShowKeyboard()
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
                        UIManager:show(InfoMessage:new{
                            text = _("PIN lock removed."),
                        })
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

function HideFolders:addToMainMenu(menu_items)
    menu_items.hide_folders = {
        text = _("Hide Folders"),
        sorting_hint = "more_tools",
        sub_item_table = {
            {
                text = _("View hidden folders"),
                callback = function()
                    self:withPinCheck(_("Enter PIN to view hidden folders"), function()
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
                text = _("PIN lock"),
                sub_item_table_func = function()
                    return self:buildPinSubMenu()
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
    local path_chooser = PathChooser:new{
        title = _("Select folder to hide"),
        select_directory = true,
        select_file = false,
        show_files = false,
        path = initial_path,
        onConfirm = function(path)
            self:confirmHideFolder(path)
        end,
    }
    UIManager:show(path_chooser)
end

function HideFolders:confirmHideFolder(folder_path)
    local norm = Vault.normalizePath(folder_path)
    if self.vault:isProtectedPath(norm) then
        UIManager:show(InfoMessage:new{
            text = _("This folder is protected and cannot be hidden."),
        })
        return
    end

    local _parent, folder_name = Vault.splitParentAndName(norm)
    UIManager:show(ConfirmBox:new{
        text = T(
            _("Hide folder \"%1\"?\n\nAll files inside will be encrypted, hashed (SHA-256), and renamed to UUIDv4 so they cannot be opened directly.\n\nPath: %2"),
            folder_name,
            norm
        ),
        ok_text = _("Hide"),
        ok_callback = function()
            UIManager:show(InfoMessage:new{
                text = T(_("Hiding \"%1\"..."), folder_name),
                timeout = 1,
            })
            UIManager:nextTick(function()
                local manifest, err = self.vault:hideFolder(norm)
                self:refreshFileManager()
                if not manifest then
                    UIManager:show(InfoMessage:new{
                        text = T(_("Failed to hide folder:\n%1"), tostring(err)),
                    })
                elseif err then
                    UIManager:show(InfoMessage:new{
                        text = T(
                            _("Folder encrypted (%1 files, %2), with warning:\n%3"),
                            manifest.file_count,
                            formatSize(manifest.total_size),
                            tostring(err)
                        ),
                    })
                else
                    local extra = ""
                    if manifest.skipped_symlinks and manifest.skipped_symlinks > 0 then
                        extra = T(_("\nSkipped symlinks: %1"), manifest.skipped_symlinks)
                    end
                    UIManager:show(InfoMessage:new{
                        text = T(
                            _("Hidden \"%1\".\nFiles: %2\nTotal size: %3%4"),
                            manifest.name,
                            manifest.file_count,
                            formatSize(manifest.total_size),
                            extra
                        ),
                    })
                end
            end)
        end,
    })
end

function HideFolders:buildHiddenFolderItems()
    local folders, list_err = self.vault:listHiddenFolders()
    if list_err then
        return {}, list_err
    end

    local items = {}
    for _i, entry in ipairs(folders) do
        local info_line = T(
            _("%1  (%2 files, %3)"),
            entry.name or entry.id,
            entry.file_count or 0,
            formatSize(entry.total_size or 0)
        )
        items[#items + 1] = {
            text = info_line,
            mandatory = formatTimestamp(entry.hidden_at),
            callback = function()
                self:showFolderActionsDialog(entry)
            end,
        }
    end
    return items, nil
end

function HideFolders:refreshHiddenFoldersMenu()
    if not self.hidden_menu then
        return
    end
    local items, list_err = self:buildHiddenFolderItems()
    if list_err then
        UIManager:show(InfoMessage:new{
            text = T(_("Error reading vault:\n%1"), tostring(list_err)),
        })
        return
    end
    local title = T(_("Hidden Folders (%1)"), #items)
    self.hidden_menu:switchItemTable(title, items)
    if #items == 0 then
        UIManager:show(InfoMessage:new{
            text = _("No hidden folders."),
            timeout = 2,
        })
    end
end

function HideFolders:showHiddenFoldersMenu()
    local items, list_err = self:buildHiddenFolderItems()
    if list_err then
        UIManager:show(InfoMessage:new{
            text = T(_("Error reading vault:\n%1"), tostring(list_err)),
        })
        return
    end
    if #items == 0 then
        UIManager:show(InfoMessage:new{
            text = _("No hidden folders."),
        })
        return
    end

    local menu
    menu = Menu:new{
        title = T(_("Hidden Folders (%1)"), #items),
        item_table = items,
        is_borderless = true,
        is_popout = false,
        title_bar_fm_style = true,
        width = Screen:getWidth(),
        height = Screen:getHeight(),
        close_callback = function()
            UIManager:close(menu)
            self.hidden_menu = nil
        end,
    }
    self.hidden_menu = menu
    UIManager:show(menu)
end

function HideFolders:showFolderActionsDialog(entry)
    local dialog
    local detail_text = T(
        _("Folder: %1\nOriginal path: %2\nFiles: %3 (%4)\nHidden at: %5\nVault UUID: %6"),
        entry.name or "",
        entry.original_path or "",
        entry.file_count or 0,
        formatSize(entry.total_size or 0),
        formatTimestamp(entry.hidden_at),
        entry.id or ""
    )

    dialog = ButtonDialog:new{
        title = detail_text,
        buttons = {
            {
                {
                    text = _("Restore folder"),
                    callback = function()
                        UIManager:close(dialog)
                        self:confirmRestoreFolder(entry)
                    end,
                },
            },
            {
                {
                    text = _("Delete permanently"),
                    callback = function()
                        UIManager:close(dialog)
                        self:confirmDeleteHiddenFolder(entry)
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
    UIManager:nextTick(function()
        local restored_path, err, conflict_path = self.vault:restoreFolder(entry.id, target_override)
        if not restored_path then
            if err == "TARGET_EXISTS" then
                local suffix = os.date("%Y%m%d_%H%M%S")
                local alt_path = (conflict_path or entry.original_path) .. "_restored_" .. suffix
                UIManager:show(ConfirmBox:new{
                    text = T(
                        _("The original path already exists:\n%1\n\nRestore to a new folder instead?\n%2"),
                        conflict_path or entry.original_path,
                        alt_path
                    ),
                    ok_text = _("Restore here"),
                    ok_callback = function()
                        self:performRestore(entry, alt_path)
                    end,
                })
            else
                UIManager:show(InfoMessage:new{
                    text = T(_("Failed to restore folder:\n%1"), tostring(err)),
                })
            end
            return
        end

        self:refreshFileManager()
        self:refreshHiddenFoldersMenu()
        UIManager:show(InfoMessage:new{
            text = T(
                _("Restored \"%1\" to:\n%2"),
                entry.name or entry.id,
                restored_path
            ),
        })
    end)
end

function HideFolders:confirmRestoreFolder(entry)
    UIManager:show(ConfirmBox:new{
        text = T(
            _("Restore folder \"%1\" to:\n%2\n\nAll files will be decrypted and verified with SHA-256."),
            entry.name or entry.id,
            entry.original_path or ""
        ),
        ok_text = _("Restore"),
        ok_callback = function()
            self:performRestore(entry, nil)
        end,
    })
end

function HideFolders:confirmDeleteHiddenFolder(entry)
    UIManager:show(ConfirmBox:new{
        text = T(
            _("Permanently delete hidden folder \"%1\" (%2 files, %3)?\n\nThis action CANNOT be undone."),
            entry.name or entry.id,
            entry.file_count or 0,
            formatSize(entry.total_size or 0)
        ),
        ok_text = _("Delete"),
        ok_callback = function()
            local ok, err = self.vault:deleteHiddenFolder(entry.id)
            if not ok then
                UIManager:show(InfoMessage:new{
                    text = T(_("Failed to delete hidden folder:\n%1"), tostring(err)),
                })
                return
            end
            self:refreshHiddenFoldersMenu()
            UIManager:show(InfoMessage:new{
                text = T(_("Deleted \"%1\" permanently."), entry.name or entry.id),
                timeout = 2,
            })
        end,
    })
end

return HideFolders
