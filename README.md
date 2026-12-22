# Hide Folders (`hidefolders.koplugin`)

A **KOReader** plugin that hides specific folders by scrambling their contents and renaming both folders and files to **UUIDv4** (with no file extensions) so they cannot be opened directly from file browsers or other apps.

## Features

- **Hide directly from File Manager**: Long-press a folder → select **Hide folder**.
- **Hide from main menu**: **Tools → Hide Folders → Hide a folder...** to pick a folder via `PathChooser`.
- **Encryption & UUIDv4 renaming**:
  - Each hidden folder is stored in the vault under a UUIDv4 directory name (e.g., `3f2504e0-4f89-41d3-9a0c-0305e82c3301`).
  - Every file inside is renamed to a **UUIDv4 with no extension** and scrambled with a fast XOR keystream (xorshift128 seeded from SHA-256 of a dedicated 32-byte key + a random 16-byte nonce per file). Uses LuaJIT FFI, so it is fast on e-reader CPUs. This is obfuscation against casual access, not strong cryptography.
  - Computes a 32-bit checksum for each file to detect corruption upon restore.
  - Metadata (original name, original path, subfolder structure, file list, checksums) is stored in a scrambled, checksummed `manifest.bin`.
  - Runs in the background in small steps with a progress message (files, %, size). **Tap the message to cancel**; cancelling leaves the original folder untouched.
  - Protects `/`, KOReader's `DataDir`, and the vault directory itself (plus their ancestors) from being hidden accidentally.
  - Automatically rolls back on error — the original folder is deleted only after encryption and manifest writing succeed.
- **Hidden Folders manager**: **Tools → Hide Folders → View hidden folders**
  - Lists hidden folders with name, file count, total size, hidden timestamp, original path, and vault UUID.
  - **Browse contents**: Tap a hidden folder to view its subfolders and files (with names and sizes).
  - **Read directly**: Tap any supported file inside a hidden folder to temporarily decrypt it to `.hidefolders_vault/.preview/` and open it directly in KOReader. Closing the book removes the temporary file and scrubs it from reading history.
  - **Long-press folder actions**: Long-press a hidden folder to open the actions dialog (**Restore folder** / **Delete permanently**).
  - **Restore folder**: Decrypts, verifies checksums, and restores to the original path by default, or to another folder you pick with **Choose another location…** (with progress and tap-to-cancel). If the destination already exists, offers `<name>_restored_<YYYYMMDD_HHMMSS>` or picking another location.
  - **Delete permanently**: Permanently removes the hidden folder from the vault (with confirmation dialog).
- **Optional PIN lock**: **Tools → Hide Folders → PIN lock** to set, change, or remove a PIN protecting the hidden folders view (stored as a salted hash with 2,000 SHA-256 rounds).
- **Dispatcher action**: Assign **Hide Folders: view hidden folders** to gestures, profiles, or hotkeys in KOReader settings.
- **Version updates**: Use **Tools → Hide Folders → Check for update** to check the latest GitHub release and install it with confirmation. Automatic update checks can be enabled under **Automatic update check** (disabled by default). KOReader is asked to restart after a successful update.

## Repository Structure

```text
hidefolders.koplugin/
├── src/                      # Self-contained plugin code for deploy / CI-CD
│   ├── _meta.lua
│   ├── main.lua
│   ├── hidefolders_crypto.lua
│   └── hidefolders_vault.lua
├── tests/                    # Automated test & static check suite
│   ├── mocks.lua
│   ├── run_tests.lua
│   ├── test_crypto.lua
│   └── test_vault.lua
└── README.md
```

## Installation

1. Copy the **contents of `src/`** into `koreader/plugins/hidefolders.koplugin/` (for CI/CD packaging, bundle only the files inside `src/` into a `hidefolders.koplugin/` folder):
   - **Kindle**: `koreader/plugins/hidefolders.koplugin/`
   - **Kobo**: `.adds/koreader/plugins/hidefolders.koplugin/`
   - **Android**: `/sdcard/koreader/plugins/hidefolders.koplugin/`
   - **Linux / Desktop**: `~/.config/koreader/plugins/hidefolders.koplugin/`
2. Ensure the installed folder is not nested an extra level deep:
   ```text
   plugins/hidefolders.koplugin/
   ├── _meta.lua
   ├── main.lua
   ├── hidefolders_crypto.lua
   └── hidefolders_vault.lua
   ```
3. Restart KOReader. The plugin will appear under **Tools → Plugin management → Hide Folders**.

## Running Tests

Requires `lua` (Lua 5.4+ or compatible LuaJIT). From the repository root, run:

```sh
lua tests/run_tests.lua
```

## Usage

### Hide a folder
- **Quick method**: In KOReader's File Manager, long-press the target folder → select **Hide folder** → confirm **Hide**.
- **Menu method**: Go to **Tools → Hide Folders → Hide a folder...** → choose a folder → confirm **Hide**.

### Browse, read, restore, or delete hidden folders
1. Go to **Tools → Hide Folders → View hidden folders** (enter your PIN if enabled).
2. **Tap** a hidden folder to browse its subfolders and files:
   - Tap a subfolder (or `..` / the back arrow) to navigate.
   - Tap a file to decrypt it temporarily and open it directly in KOReader (automatically cleaned up and removed from history when closed).
   - Long-press a file to view its details (name, path, size, modified date) and open it.
3. **Long-press** a hidden folder to open the actions dialog:
   - **Restore folder**: Choose **Restore to original location** (default) or **Choose another location…** to pick a parent folder; the folder is restored as `<chosen folder>/<name>` with checksum verification.
   - **Delete permanently**: Permanently delete the hidden folder from the device.

## Storage & Security

- Default vault location: `<KOReader DataDir>/.hidefolders_vault/`
  - `.key`: Randomly generated 32-byte master key.
  - `<folder-uuid4>/manifest.bin`: Scrambled, checksummed metadata.
  - `<folder-uuid4>/blobs/<file-uuid4>`: Encrypted file blobs without original names or extensions.
- PIN settings (if enabled): `<KOReader SettingsDir>/hidefolders.lua`.

## Important Notes

- **Do NOT delete or lose `.hidefolders_vault/.key`.** Without `.key`, vault contents **cannot be decrypted or restored**.
- When backing up or migrating devices, back up the **entire** `.hidefolders_vault/` directory (including the hidden `.key` file).
- Symbolic links (symlinks) are skipped while hiding folders to prevent infinite loops; any skipped count is reported when done.
- Make sure you have free storage at least equal to the folder size before hiding (the original folder is removed only after encryption completes safely).
- This plugin is designed for local privacy on e-readers (hiding content and preventing direct access). It does not replace full-disk encryption if an attacker has access to both the vault and `.key`.
