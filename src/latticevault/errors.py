"""Every error the app raises on purpose. The messages are safe to show to the user."""


class VaultError(Exception):
    """Base class, so callers can catch every expected problem at once."""


class UnlockError(VaultError):
    """Wrong master password, or the file was changed. We cannot tell which."""


class VaultFormatError(VaultError):
    """The file is not a vault we understand."""


class VaultConflictError(VaultError):
    """The file changed on disk since we opened it."""


class EntryError(VaultError):
    """An entry is missing or has invalid fields."""


class ShareError(VaultError):
    """A sharing address or shared password is invalid."""
