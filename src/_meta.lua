local _ = require("gettext")

return {
    fullname = _("Hide Folders"),
    description = _([[Hides specific folders by encrypting and hashing their contents, renaming folders and files to UUIDv4 so they cannot be opened directly, and providing a Hidden Folders manager to browse, read, restore, or permanently delete them.]]),
    version = "1.2.0",
}
