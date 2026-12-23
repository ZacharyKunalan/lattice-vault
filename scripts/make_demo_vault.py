"""Create demo.lvault, filled with made-up logins, for trying the app and taking screenshots."""

from pathlib import Path

from latticevault.generator import generate_password
from latticevault.vault import Vault

PASSWORD = "demo password only"  # noqa: S105 - protects nothing but fake data
LOGINS = [
    ("Fernhill Bank", "alex.demo@example.com", "https://bank.example.com", ""),
    ("GitHub", "alex-demo", "https://github.com", "Recovery codes are in the blue folder."),
    ("Home Wi-Fi", "", "", "Router is behind the TV."),
    ("Moonbeam Music", "alex.demo@example.com", "https://music.example.com", "Family plan"),
    ("Northwind Airlines", "NW-004417", "https://air.example.com", ""),
    ("Paper Lantern Books", "alex.demo@example.com", "https://books.example.com", ""),
    ("University portal", "s1234567", "https://portal.example.edu", ""),
    ("Work email", "alex@work.example.com", "https://mail.example.com", ""),
]

if __name__ == "__main__":
    path = Path("demo.lvault")
    vault = Vault.create(path, PASSWORD)
    for site, username, url, notes in LOGINS:
        vault.add(
            {
                "site": site,
                "username": username,
                "password": generate_password(),
                "url": url,
                "notes": notes,
            }
        )
    print(f"Created {path}. Its master password is at the top of this script.")
    print("Open it with: vault --vault demo.lvault web")
