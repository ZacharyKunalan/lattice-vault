# Lattice Vault

[![Tests](https://github.com/ZacharyKunalan/lattice-vault/actions/workflows/tests.yml/badge.svg)](https://github.com/ZacharyKunalan/lattice-vault/actions/workflows/tests.yml)
[![Security](https://github.com/ZacharyKunalan/lattice-vault/actions/workflows/security.yml/badge.svg)](https://github.com/ZacharyKunalan/lattice-vault/actions/workflows/security.yml)

A password manager that runs only on your own computer, with **post-quantum secure sharing**. Logins are stored in one encrypted file. You can send a login to another person with hybrid ML-KEM-768 + X25519 encryption, which is designed to resist future quantum computers.

![The dashboard, showing a list of made-up logins](docs/screenshots/dashboard.png)

> **This is a learning project and has not been professionally audited.** Please keep your real passwords in an audited tool such as Bitwarden or KeePassXC.

## What it does

- Stores the site, username, password, website and notes for each login
- Keeps the logins and API keys of each project together in folders
- Unlocks with one master password, and locks itself after 5 minutes without activity
- Generates strong random passwords
- Clears a copied password from the clipboard after 30 seconds
- Shares a single login with another person, encrypted so that only their vault can open it
- Saves an encrypted backup, and restores it on a new computer
- Runs as a Windows app with its own window, in your browser, or from the terminal

| Add a login | Share it securely |
|---|---|
| ![Add login form with password generator](docs/screenshots/add-login.png) | ![Sharing form with fingerprint check](docs/screenshots/share.png) |

## Install and run

You need [Python 3.11 or newer](https://www.python.org/downloads/) and [Git](https://git-scm.com/downloads).

**Windows (PowerShell)**

```powershell
git clone https://github.com/ZacharyKunalan/lattice-vault
cd lattice-vault
py -m venv .venv
.venv\Scripts\python -m pip install .
.venv\Scripts\python -m latticevault install-shortcuts
```

This puts **Lattice Vault** on your desktop and in the Start menu. To keep it on the taskbar, open it, right-click its taskbar icon and choose "Pin to taskbar".

To update later, close the app and run this in the `lattice-vault` folder:

```powershell
git pull
.venv\Scripts\python -m pip install .
.venv\Scripts\python -m latticevault install-shortcuts
```

**macOS or Linux**

```bash
git clone https://github.com/ZacharyKunalan/lattice-vault
cd lattice-vault
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/vault web
```

The first time, the app asks you to choose a master password. `vault web` opens it in your browser and also works on Windows. Press Ctrl+C in the terminal to stop it.

To look around with made-up data first, run `scripts/make_demo_vault.py` with the same Python. It prints the command to open the demo vault. The master password is `demo password only`.

### Terminal commands

On Windows, type `.venv\Scripts\python -m latticevault` in place of `vault`. The short `vault` command also exists, but it is an unsigned program that Smart App Control may block.

| Command | What it does |
|---|---|
| `vault init` | Create a vault |
| `vault add` | Save a login |
| `vault get github` | Show a login and copy its password |
| `vault list` | List logins, or search with `vault list bank` |
| `vault move github "Project A"` | Put a login in a folder, creating it if needed |
| `vault folders` | List your folders |
| `vault edit github` / `vault delete github` | Change or remove a login |
| `vault generate` | Print a random password |
| `vault change-master-password` | Choose a new master password |
| `vault address` | Show your sharing address |
| `vault share github --to friend.lvaddress` | Encrypt a login for someone |
| `vault receive --from file.lvshare` | Open a login sent to you |
| `vault backup E:\` | Save an encrypted copy, for example to a USB stick |
| `vault restore my-backup.lvault` | Bring a backup back on a computer without a vault |
| `vault web` | Open the app in your browser |
| `vault install-shortcuts` | Add the desktop and Start menu shortcuts (Windows) |

The vault is saved in `.lattice-vault/my.lvault` in your home folder. If you lose it, or forget the master password, nobody can recover your logins.

### Backups

Click **Back up** in the app and save the file somewhere other than this computer. The copy is encrypted, just like the vault. On a new computer, choose "Restore from a backup instead" on the first page. A backup opens with the master password you had when you made it, so make a new one after you change your password.

## How the encryption works

**Opening the vault**

```mermaid
flowchart TD
    P[Master password] -->|Argon2id, slow on purpose| M[Master key]
    M -->|HKDF| W[Wrap key]
    M -->|HKDF| B[Bind key]
    W -->|decrypts| I[Private key<br/>ML-KEM-768 + X25519]
    I -->|opens| V[Vault key<br/>new random key for each save]
    V --> K[Body key]
    B --> K
    K -->|AES-256-GCM| E[Your logins]
```

**Sharing a login**

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    B->>A: Sharing address (public, not secret)
    A->>B: Phone call: do the fingerprints match?
    Note over A: Encrypts the login to Bob's address<br/>with ML-KEM-768 + X25519
    A->>B: Encrypted text, by email or chat
    Note over B: Only Bob's private key opens it
```

### Why post-quantum?

The vault file itself is protected by AES-256 and Argon2id, which are not the kind of encryption quantum computers are expected to break. **Sharing is different.** It needs public-key encryption, and the classical kind (RSA and elliptic curves) could be broken by a large enough quantum computer. Someone could record a message today and decrypt it years later, known as "harvest now, decrypt later".

Lattice Vault therefore shares with ML-KEM-768, the lattice-based standard that [NIST published in 2024](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards), combined with X25519. An attacker has to break **both**.

No encryption here is home-made. It all comes from the [`cryptography`](https://cryptography.io) and [`argon2-cffi`](https://argon2-cffi.readthedocs.io) libraries. [docs/DESIGN.md](docs/DESIGN.md) explains every choice in simple terms.

## Threat model

**What it is designed to protect against**

| Threat | Protection |
|---|---|
| Someone steals the vault file | Everything in it is encrypted with AES-256-GCM |
| They guess master passwords quickly | Argon2id makes each guess cost 64 MiB of memory |
| Someone edits the vault file | Any change is detected and the file will not open |
| Someone records a shared login and has a quantum computer later | Hybrid ML-KEM-768 + X25519 |
| Someone swaps the address you are sharing to | The two people compare fingerprints by phone |
| Another device on the network connects | The app only listens on `127.0.0.1`, this computer |
| A malicious website attacks the app through your browser | CSRF tokens, `SameSite` cookies, host name check and a strict Content Security Policy |
| You walk away from the screen | Automatic lock, and the keys are dropped from the app |

**What it does not protect against**

- **Malware on your computer.** It can record your typing or read memory while the vault is open.
- **A weak or reused master password.** Argon2id slows guessing down but cannot stop it.
- **Someone restoring an old copy of your vault file.** It is a genuine file, so it still opens with the password it had then.
- **Someone pretending to be the sender of a shared login.** Shares are private but not signed. Only accept one you expected.

## Security testing

This has been tested with automated tools, but no security professional has reviewed it. The tools below run again on every change to `main`, and the two scanners also run every week.

| Tool | What it does | Result |
|---|---|---|
| [CodeQL](https://codeql.github.com) | Reads the code and looks for known kinds of security bugs | Found 1 issue: a demo script printed its made-up password. Fixed. |
| [OWASP ZAP](https://www.zaproxy.org) | Attacks the running app, while logged in to a vault of fake logins | No vulnerability found. It suggested two more safety headers for the browser, which were added. 7 other kinds of warning were checked by hand and are [listed with the reasons](scripts/zap_rules.tsv). |
| [Hypothesis](https://hypothesis.readthedocs.io) (fuzzing) | Feeds in broken vault files, shared logins and web requests | 160,000 tries without a crash, and no damaged vault was accepted |

`pip-audit` also checks the libraries for known vulnerabilities. Tools like these find common mistakes. They cannot prove that the design is right.

## Limitations

- Not professionally audited.
- Python cannot reliably erase secrets from memory. Locking drops them, but copies may remain until the memory is reused.
- Windows clipboard history (Win+V) and cloud clipboard can keep a copied password after the app clears it. Turn them off if you copy passwords.
- The size of the vault file gives a rough idea of how much is in it.
- If someone gets your vault file *and* master password, they can also open every login shared with you before, if they recorded it.
- The hybrid mode follows a construction that is still an [IETF draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), although ML-KEM itself is a finished standard.
- No browser autofill, phone app or sync.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
mypy
FUZZ=deep pytest tests/test_fuzz.py   # the long fuzzing run, a few minutes
```

The tests run on Windows and Linux for every push. They cover normal use, wrong passwords, a change to each field of the vault file, and hostile shared logins. One test blocks unsigned programs on a Windows machine, as Smart App Control does, then opens the real app from its shortcut, types into it, and makes and restores a backup.

```
src/latticevault/
  crypto.py      all cryptography, in one place
  vault.py       the encrypted file
  sharing.py     addresses and shared logins
  entries.py     what a login is, and input checks
  cli.py         terminal commands
  web/           Flask app, page and styles
  desktop.py     the Windows app window
  shortcuts.py   desktop and Start menu shortcuts
```
