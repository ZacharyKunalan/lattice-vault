"""Create demo.lvault, filled with made-up logins, for trying the app and taking screenshots."""

from pathlib import Path

from latticevault.generator import generate_password
from latticevault.vault import Vault

PASSWORD = "demo password only"  # noqa: S105 - protects nothing but fake data
LOGINS = [
    ("Fernhill Bank", "alex.demo@example.com", "https://bank.example.com", "", ""),
    ("GitHub", "alex-demo", "https://github.com", "Recovery codes are in the blue folder.", ""),
    ("Home Wi-Fi", "", "", "Router is behind the TV.", ""),
    ("Moonbeam Music", "alex.demo@example.com", "https://music.example.com", "Family plan", ""),
    ("Database password", "app_user", "", "", "Project A"),
    ("Weather API key", "", "https://weather.example.com", "Free plan", "Project A"),
    ("Payments API key", "", "https://pay.example.com", "Test mode only", "Project B"),
    ("Work email", "alex@work.example.com", "https://mail.example.com", "", "Work"),
]

if __name__ == "__main__":
    path = Path("demo.lvault")
    vault = Vault.create(path, PASSWORD)
    for site, username, url, notes, folder in LOGINS:
        vault.add(
            {
                "site": site,
                "username": username,
                "password": generate_password(),
                "url": url,
                "notes": notes,
                "folder": folder,
            }
        )
    print(f"Created {path}. Its master password is at the top of this script.")
    print("Open it with: vault --vault demo.lvault web")
