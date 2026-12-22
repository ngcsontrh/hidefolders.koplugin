# Hide Folders (`hidefolders.koplugin`)

A **KOReader** plugin that lets you hide private folders from your library and file browser, browse and read their files directly inside KOReader, and restore or delete them anytime.

## Screenshots

| Hide a folder from File Manager | Plugin Menu |
| :---: | :---: |
| ![Hide folder option in File Manager long-press dialog](docs/images/hide-folder.png) | ![Hide Folders submenu in KOReader](docs/images/menu.png) |
| **Hidden Folders List** | **Restore or Delete Actions** |
| ![Hidden Folders manager showing a hidden folder](docs/images/hidden-folders.png) | ![Long-press actions dialog to restore or delete a hidden folder](docs/images/folder-actions.png) |

## Features

- **Quick hiding**: Hide a folder straight from KOReader's File Manager or pick one from the plugin menu.
- **Hidden and scrambled storage**: Files inside hidden folders are renamed without extensions and scrambled so they cannot be browsed or opened directly by other apps.
- **Safe background processing**: Shows progress while hiding or restoring. Tap the progress message to cancel safely. If anything goes wrong while hiding, your original folder is kept untouched.
- **Built-in browser & reader**: Browse subfolders and open supported files directly from the hidden folders list. When you close the file, temporary data is cleaned up and removed from reading history.
- **Flexible restore**: Restore a folder back to its original location or pick a new destination folder.
- **Optional PIN lock**: Protect access to your hidden folders list with a PIN.
- **Gesture & hotkey shortcut**: Assign **Hide Folders: view hidden folders** to any gesture, profile, or hotkey in KOReader settings.
- **In-app updates**: Check for and install new releases directly inside KOReader.

## Installation

1. Download `hidefolders.koplugin.zip` from the [Latest Release](https://github.com/ngcsontrh/hidefolders.koplugin/releases/latest).
2. Extract the zip file so the `hidefolders.koplugin` folder is placed inside your device's KOReader `plugins/` directory:
   - **Kindle**: `koreader/plugins/hidefolders.koplugin/`
   - **Kobo**: `.adds/koreader/plugins/hidefolders.koplugin/`
   - **Android**: `/sdcard/koreader/plugins/hidefolders.koplugin/`
   - **Linux / Desktop**: `~/.config/koreader/plugins/hidefolders.koplugin/`
3. Make sure the folder is not nested an extra level deep (for example, avoid `plugins/hidefolders.koplugin/hidefolders.koplugin/`).
4. Restart KOReader. You can access the plugin under **Tools → More tools → Hide Folders** (and see it listed under **Tools → More tools → Plugin management**).

## Usage

### Hide a folder

- **From File Manager (quick)**: Long-press the folder you want to hide → tap **Hide folder** → confirm **Hide**.
- **From the menu**: Go to **Tools → More tools → Hide Folders → Hide a folder...** → select a folder → confirm **Hide**.

Important system folders (such as `/` and KOReader's own data/vault folders) are protected and cannot be hidden accidentally.

### Browse and read hidden files

1. Go to **Tools → More tools → Hide Folders → View hidden folders** (enter your PIN if enabled).
2. Tap a hidden folder to browse its subfolders and files.
3. Tap a file to open and read it directly in KOReader. Closing the book automatically cleans up the temporary copy and removes it from your reading history.
4. Long-press a file to view its details (name, path, size, and modified date) or open it.

### Restore or delete a hidden folder

1. Open **Tools → More tools → Hide Folders → View hidden folders**.
2. Long-press the hidden folder you want to manage:
   - **Restore folder**: Choose **Restore to original location** or **Choose another location…** to restore it elsewhere. If a folder with the same name already exists at the destination, you will be asked how to proceed.
   - **Delete permanently**: Permanently removes the hidden folder after confirmation. This cannot be undone.

### PIN lock

Go to **Tools → More tools → Hide Folders → PIN lock** to **Set PIN**, **Change PIN**, or **Remove PIN**. When enabled, you will be asked for your PIN before viewing hidden folders.

### Shortcut gesture or hotkey

In KOReader settings, you can bind the action **Hide Folders: view hidden folders** to a gesture, profile, or hotkey for faster access.

## Updating

### Update directly in KOReader

1. Make sure your device is connected to Wi-Fi / internet.
2. Go to **Tools → More tools → Hide Folders → Check for update**.
3. If a newer release is available, confirm to download and install it.
4. Restart KOReader when prompted to start using the new version.

You can also enable **Automatic update check** in the same menu (disabled by default) to have KOReader check for updates automatically on startup.

### Update manually from GitHub Releases

1. Download the newest `hidefolders.koplugin.zip` from the [Releases page](https://github.com/ngcsontrh/hidefolders.koplugin/releases/latest).
2. Extract it and replace the existing `hidefolders.koplugin/` folder inside your KOReader `plugins/` directory.
3. Restart KOReader. Your hidden folders and PIN setting are kept intact.

## Important Notes

- **Back up your vault when changing devices**: Hidden folders are stored inside `<KOReader data folder>/.hidefolders_vault/`. If you back up your device or move to a new e-reader, copy the **entire** `.hidefolders_vault/` folder — including the hidden `.key` file inside it. **Do not delete `.key`**, or your hidden folders cannot be restored.
- **Check free storage**: Before hiding a folder, make sure you have enough free space (at least equal to the folder's size). Your original folder is only removed after the hidden copy is safely created.
- **Symbolic links**: Symbolic links inside a folder are skipped when hiding; the total skipped count is shown when finished.
- **Privacy scope**: This plugin is meant for everyday local privacy on e-readers (hiding folders from casual browsing and preventing direct opening). It is not a substitute for full-disk encryption if someone has full access to your device storage and vault files.
