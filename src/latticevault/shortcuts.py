"""Puts Lattice Vault on the Windows desktop and in the Start menu."""

from __future__ import annotations

import sys
from pathlib import Path

from latticevault.desktop import APP_ID, ICON, TITLE, launch_command
from latticevault.errors import VaultError


def install() -> list[Path]:
    """Create both shortcuts, replacing older ones with the same name."""
    if sys.platform != "win32":
        raise VaultError("Shortcuts are only available on Windows.")
    from win32com.shell import shell, shellcon

    program, arguments = launch_command()
    if not program.exists():
        raise VaultError(f"{program} is missing. Install the app again, then retry.")
    created = []
    # Ask Windows where these folders are. OneDrive often moves the desktop.
    for folder in (shellcon.FOLDERID_Desktop, shellcon.FOLDERID_Programs):
        link = Path(shell.SHGetKnownFolderPath(folder)) / f"{TITLE}.lnk"
        _write(link, program, arguments)
        created.append(link)
    return created


def _write(link_path: Path, program: Path, arguments: str) -> None:
    if sys.platform != "win32":
        return
    import pythoncom
    from win32com.propsys import propsys, pscon
    from win32com.shell import shell

    link = pythoncom.CoCreateInstance(
        shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink
    )
    link.SetPath(str(program))
    link.SetArguments(arguments)
    link.SetWorkingDirectory(str(program.parent))
    link.SetIconLocation(str(ICON), 0)
    link.SetDescription("Password manager with post-quantum sharing")
    store = link.QueryInterface(propsys.IID_IPropertyStore)
    store.SetValue(pscon.PKEY_AppUserModel_ID, propsys.PROPVARIANTType(APP_ID, pythoncom.VT_LPWSTR))
    store.Commit()
    link.QueryInterface(pythoncom.IID_IPersistFile).Save(str(link_path), True)
