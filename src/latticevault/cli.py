"""The ``vault`` command. It only handles typing and printing; the engine does the work.

Every command asks for the master password again, so nothing stays unlocked
between commands. Passwords are always typed at a hidden prompt, never passed as
arguments, because arguments end up in the terminal history.
"""

from __future__ import annotations

import time
from pathlib import Path

import click

from latticevault import __version__, clipboard, sharing
from latticevault.entries import Entry
from latticevault.errors import VaultError
from latticevault.generator import DEFAULT_LENGTH, generate_password
from latticevault.vault import Vault, backup_name, check_master_password

DEFAULT_PATH = Path.home() / ".lattice-vault" / "my.lvault"


class FriendlyGroup(click.Group):
    """Shows expected problems as one clear line instead of a Python traceback."""

    def invoke(self, ctx: click.Context) -> object:
        try:
            return super().invoke(ctx)
        except VaultError as exc:
            raise click.ClickException(str(exc)) from exc


@click.group(cls=FriendlyGroup)
@click.version_option(__version__)
@click.option(
    "--vault",
    "path",
    type=click.Path(path_type=Path, dir_okay=False),
    default=DEFAULT_PATH,
    envvar="LATTICE_VAULT",
    show_default=True,
    help="Which vault file to use.",
)
@click.pass_context
def main(ctx: click.Context, path: Path) -> None:
    """Lattice Vault: a local password manager with post-quantum secure sharing."""
    ctx.obj = path


def _unlock(path: Path) -> Vault:
    if not path.exists():
        raise VaultError(f"No vault found at {path}. Create one with: vault init")
    return Vault.unlock(path, click.prompt("Master password", hide_input=True))


def _new_master_password() -> str:
    password: str = click.prompt(
        "New master password", hide_input=True, confirmation_prompt="Type it again"
    )
    check_master_password(password)
    return password


def _pick(vault: Vault, query: str) -> Entry:
    """Find one entry by name, asking which one if several match."""
    matches = vault.entries(query)
    exact = [entry for entry in matches if entry.site.casefold() == query.casefold()]
    matches = exact or matches
    if not matches:
        raise VaultError(f"Nothing matches '{query}'. See everything with: vault list")
    if len(matches) == 1:
        return matches[0]
    for number, entry in enumerate(matches, start=1):
        click.echo(f"  {number}. {entry.site}  {entry.username}")
    choice: int = click.prompt("Which one?", type=click.IntRange(1, len(matches)))
    return matches[choice - 1]


def _ask_password(current: str = "") -> str:
    hint = "leave empty to keep the current one" if current else "leave empty to generate one"
    typed: str = click.prompt(f"Password ({hint})", hide_input=True, default="", show_default=False)
    if typed:
        return typed
    if current:
        return current
    click.echo(f"Generated a random {DEFAULT_LENGTH}-character password.")
    return generate_password()


@main.command()
@click.pass_obj
def init(path: Path) -> None:
    """Create a new vault."""
    if path.exists():
        raise VaultError(f"A vault already exists at {path}.")
    click.echo("Choose a master password. If you forget it, nobody can recover your vault.")
    Vault.create(path, _new_master_password())
    click.secho(f"Vault created at {path}", fg="green")


@main.command()
@click.option("--folder", default="", help="Put it in this folder. Creates it if needed.")
@click.pass_obj
def add(path: Path, folder: str) -> None:
    """Save a new login."""
    vault = _unlock(path)
    entry = vault.add(
        {
            "site": click.prompt("Site"),
            "username": click.prompt("Username or email", default="", show_default=False),
            "password": _ask_password(),
            "url": click.prompt("URL", default="", show_default=False),
            "notes": click.prompt("Notes", default="", show_default=False),
            "folder": folder,
        }
    )
    click.secho(f"Saved {entry.site}", fg="green")


@main.command()
@click.argument("site")
@click.option("--show", is_flag=True, help="Print the password instead of copying it.")
@click.pass_obj
def get(path: Path, site: str, show: bool) -> None:
    """Show a login and copy its password."""
    entry = _pick(_unlock(path), site)
    click.secho(entry.site, bold=True)
    details = (
        ("Folder", entry.folder),
        ("Username", entry.username),
        ("URL", entry.url),
        ("Notes", entry.notes),
    )
    for label, value in details:
        if value:
            click.echo(f"{label}: {value}")
    if show:
        click.echo(f"Password: {entry.password}")
    elif clipboard.copy(entry.password):
        seconds = clipboard.CLEAR_AFTER_SECONDS
        click.echo(f"Password copied. Clearing it in {seconds} seconds (Ctrl+C to clear now).")
        try:
            time.sleep(seconds)
        except KeyboardInterrupt:
            click.echo()
        finally:
            clipboard.clear_if_still(entry.password)
        click.echo("Clipboard cleared.")
    else:
        click.echo("No clipboard available here. Use --show to print the password.")


@main.command("list")
@click.argument("search", default="")
@click.option("--folder", help="Only this folder.")
@click.pass_obj
def list_entries(path: Path, search: str, folder: str | None) -> None:
    """List saved logins, optionally filtered by SEARCH."""
    entries = _unlock(path).entries(search)
    if folder is not None:
        entries = [entry for entry in entries if entry.folder.casefold() == folder.casefold()]
    if not entries:
        click.echo("Nothing found.")
        return
    width = max(len(entry.site) for entry in entries)
    for entry in entries:
        place = f"  [{entry.folder}]" if entry.folder else ""
        click.echo(f"{entry.site:<{width}}  {entry.username}{place}")


@main.command()
@click.pass_obj
def folders(path: Path) -> None:
    """List your folders and how many logins each one has."""
    vault = _unlock(path)
    if not vault.folders():
        click.echo('No folders yet. Make one with: vault move SITE "Folder name"')
    for name in vault.folders():
        count = sum(entry.folder == name for entry in vault.entries())
        click.echo(f"{name}  ({count})")


@main.command()
@click.argument("site")
@click.argument("folder", default="")
@click.pass_obj
def move(path: Path, site: str, folder: str) -> None:
    """Move a login to FOLDER, creating it if needed. Without FOLDER, take it out."""
    vault = _unlock(path)
    entry = vault.update(_pick(vault, site).id, {"folder": folder})
    where = f"to {entry.folder}" if entry.folder else "out of its folder"
    click.secho(f"Moved {entry.site} {where}", fg="green")


@main.command()
@click.argument("site")
@click.pass_obj
def edit(path: Path, site: str) -> None:
    """Change a saved login. Press Enter to keep a value."""
    vault = _unlock(path)
    entry = _pick(vault, site)
    vault.update(
        entry.id,
        {
            "site": click.prompt("Site", default=entry.site),
            "username": click.prompt("Username or email", default=entry.username),
            "password": _ask_password(entry.password),
            "url": click.prompt("URL", default=entry.url),
            "notes": click.prompt("Notes", default=entry.notes),
        },
    )
    click.secho("Saved", fg="green")


@main.command()
@click.argument("site")
@click.pass_obj
def delete(path: Path, site: str) -> None:
    """Delete a saved login."""
    vault = _unlock(path)
    entry = _pick(vault, site)
    click.confirm(f"Delete {entry.site} ({entry.username})? This cannot be undone", abort=True)
    vault.delete(entry.id)
    click.secho("Deleted", fg="green")


@main.command()
@click.option("--length", default=DEFAULT_LENGTH, show_default=True)
@click.option("--no-symbols", is_flag=True, help="Letters and digits only.")
def generate(length: int, no_symbols: bool) -> None:
    """Print a strong random password."""
    click.echo(generate_password(length, symbols=not no_symbols))


@main.command("change-master-password")
@click.pass_obj
def change_master_password(path: Path) -> None:
    """Choose a new master password."""
    current: str = click.prompt("Current master password", hide_input=True)
    vault = Vault.unlock(path, current)
    vault.change_master_password(current, _new_master_password())
    click.secho("Master password changed", fg="green")


@main.command()
@click.argument("destination", type=click.Path(path_type=Path))
@click.pass_obj
def backup(path: Path, destination: Path) -> None:
    """Save an encrypted copy of the vault to DESTINATION, a folder or a new file."""
    copy = _unlock(path).backup()
    if destination.is_dir():
        destination = destination / backup_name()
    try:
        with destination.open("xb") as file:  # "x" refuses to replace an existing file
            file.write(copy)
    except FileExistsError as exc:
        raise VaultError(f"{destination} already exists. Choose another name.") from exc
    click.secho(f"Backup saved to {destination}", fg="green")
    click.echo("It opens with the master password you have today, even if you change it later.")


@main.command()
@click.argument("backup_file", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.pass_obj
def restore(path: Path, backup_file: Path) -> None:
    """Bring back a vault from BACKUP_FILE. Only works where there is no vault yet."""
    if path.exists():
        raise VaultError(f"A vault already exists at {path}. Move it away first.")
    password: str = click.prompt("Master password of the backup", hide_input=True)
    vault = Vault.restore(path, backup_file.read_bytes(), password)
    click.secho(f"Restored {len(vault.entries())} logins to {path}", fg="green")


@main.command()
@click.option("--out", type=click.Path(path_type=Path, dir_okay=False), help="Save to a file.")
@click.pass_obj
def address(path: Path, out: Path | None) -> None:
    """Show your sharing address, so others can send you passwords."""
    key = _unlock(path).identity.public
    text = sharing.address_of(key)
    if out:
        out.write_text(text + "\n", encoding="utf-8")
        click.echo(f"Saved to {out}")
    else:
        click.echo(text)
    click.echo(f"\nFingerprint: {sharing.fingerprint(key)}")
    click.echo("The address is not secret. Read the fingerprint out by phone to confirm it.")


@main.command()
@click.argument("site")
@click.option(
    "--to",
    "address_file",
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    help="File with the other person's address. Without it, you paste the address.",
)
@click.option("--out", type=click.Path(path_type=Path, dir_okay=False), help="Save to a file.")
@click.pass_obj
def share(path: Path, site: str, address_file: Path | None, out: Path | None) -> None:
    """Encrypt one login for another person."""
    entry = _pick(_unlock(path), site)
    text = (
        address_file.read_text(encoding="utf-8", errors="replace")
        if address_file
        else click.prompt("Their address")
    )
    recipient = sharing.parse_address(text)
    click.echo(f"Their fingerprint: {sharing.fingerprint(recipient)}")
    click.confirm("Did you check this with them, by phone or in person?", abort=True)
    shared = sharing.share_entry(entry, recipient)
    if out:
        out.write_text(shared + "\n", encoding="utf-8")
        click.echo(f"Saved to {out}. It is safe to send: only they can open it.")
    else:
        click.echo(shared)


@main.command()
@click.option(
    "--from",
    "share_file",
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    help="File you were sent. Without it, you paste the text.",
)
@click.pass_obj
def receive(path: Path, share_file: Path | None) -> None:
    """Open a login that someone shared with you."""
    vault = _unlock(path)
    text = (
        share_file.read_text(encoding="utf-8", errors="replace")
        if share_file
        else click.prompt("Shared text")
    )
    fields = sharing.open_share(text, vault.identity)
    click.echo(f"Site: {fields['site']}\nUsername: {fields.get('username', '')}")
    click.echo("Lattice Vault cannot prove who sent this. Only save it if you expected it.")
    click.confirm("Save it to your vault?", abort=True)
    vault.add(fields)
    click.secho("Saved", fg="green")


@main.command()
@click.option("--port", default=8765, show_default=True, type=click.IntRange(1024, 65535))
@click.option(
    "--lock-after",
    default=5,
    show_default=True,
    type=click.IntRange(1, 60),
    help="Minutes without activity before locking.",
)
@click.option("--no-browser", is_flag=True, help="Do not open the browser.")
@click.pass_obj
def web(path: Path, port: int, lock_after: int, no_browser: bool) -> None:
    """Open the web interface (only reachable from this computer)."""
    from latticevault.web import serve

    serve(path, port=port, lock_after_seconds=lock_after * 60, open_browser=not no_browser)


@main.command("install-shortcuts")
def install_shortcuts() -> None:
    """Put Lattice Vault on the desktop and in the Start menu (Windows)."""
    from latticevault import shortcuts

    for link in shortcuts.install():
        click.echo(f"Created {link}")
