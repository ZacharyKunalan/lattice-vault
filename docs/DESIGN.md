# Design notes

This explains each technical choice in plain language. Each section ends with a short answer you could give in an interview.

## The big picture

There are three layers, and each only knows about the one below it:

1. **The engine** (`crypto.py`, `vault.py`, `sharing.py`) does the encryption and saves the file.
2. **The terminal commands** (`cli.py`) ask questions and print answers.
3. **The web interface** (`web/`) does the same in a browser.

Both interfaces use the same engine, so there is only one place where security can go wrong and only one place to review.

## 1. Argon2id: from password to key

Encryption needs a 256-bit key, but people remember passwords. Argon2id turns one into the other. It is deliberately slow and uses 64 MiB of memory for every attempt. You do not notice when unlocking once. An attacker trying billions of guesses does, because graphics cards that guess fast do not have 64 MiB to spare for each guess running at the same time.

A random **salt** is mixed in. It is not secret. It makes sure that two people with the same password get different keys, so nobody can prepare a list of guesses in advance.

The settings (3 passes, 64 MiB, 4 lanes) are the second recommended option in [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html), the Argon2 standard. They are stored in the file so they can be raised later. The app refuses extreme values, so that a tampered file cannot ask for terabytes of memory.

> **Interview answer:** "A normal hash is too fast, so guesses are cheap. Argon2id is memory-hard, which makes guessing expensive even on GPUs."

## 2. AES-256-GCM: encrypting the data

AES-256 scrambles the data. The GCM part adds a tamper check: if a single bit of the file changes, decryption fails instead of returning wrong data. The unencrypted part at the top of the file (settings and algorithm names) is covered by the same check.

GCM has one strict rule: never use the same key and nonce (a one-time number) twice. This app avoids the problem by making a new random key for the logins on every save, plus a random nonce.

**Is AES-256 safe from quantum computers?** The best known quantum attack, Grover's algorithm, would reduce its strength from 256 to about 128 bits. That is still far out of reach.

> **Interview answer:** "GCM gives confidentiality and integrity together. A tampered vault fails to open, and I have a test that changes each field in the file to prove it."

## 3. ML-KEM-768 and X25519: the post-quantum part

AES needs both sides to have the same key. That is fine for your own vault, but how do you get a key to someone else? With **public-key encryption**: they give you a public key, you lock something with it, and only their private key unlocks it.

- **X25519** is the classical way, based on elliptic curves. It is well tested, but Shor's algorithm on a large quantum computer would break it.
- **ML-KEM-768** (once called Kyber) is based on lattices, a maths problem with no known efficient quantum attack. It is a NIST standard, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), but newer and less tested.

Using both is called **hybrid mode**. An attacker must break both. If a flaw turns up in ML-KEM, X25519 still protects you against today's computers. If quantum computers arrive, ML-KEM still protects you.

The two are combined with **HPKE** ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)), a standard recipe for "encrypt this to a public key". The `cryptography` library provides the whole combination, so this project contains no custom way of mixing the keys.

> **Interview answer:** "Shor's algorithm breaks RSA and elliptic curves, not AES. So the post-quantum part belongs where public keys are used, which is sharing. Hybrid means being wrong about one algorithm is survivable."

## 4. Does the vault itself need the post-quantum layer?

Honestly, no. The vault key is also wrapped with the hybrid key pair, but for a file that never leaves your computer, Argon2id and AES-256 already do the job. The layer is there because the key pair has to live in the vault for sharing anyway, and because it would let a future sync feature give another device access without knowing the master password.

It did create a subtle problem worth knowing about. Your sharing address is public, so *anyone* can encrypt something to it. If the vault key were protected by the key pair alone, an attacker who could edit your file could swap in their own vault key and their own fake logins, and the file would open normally.

The fix is the **bind key**. It comes from the master password and is mixed into the key that encrypts the logins. Without the password, a forged file cannot open. The test `test_public_key_alone_cannot_forge_a_vault` tries this attack.

> **Interview answer:** "Encrypting to a public key hides data but does not prove who wrote it. I mixed in a password-derived key so the file is authenticated too."

## 5. Sharing

1. Bob sends Alice his **address**, which is his public key plus a checksum that catches copying mistakes.
2. Alice sees a **fingerprint**, a short code calculated from the address, and checks it with Bob by phone. This matters because someone in the middle could replace the address with their own.
3. Alice's app encrypts one login to that address. Extra padding hides the password's length.
4. Bob pastes the result, sees a preview and decides whether to save it.

Shared logins come from someone else, so they are treated as untrusted. Fields are checked for length and hidden characters, the page never inserts them as HTML, and only `http` and `https` links are clickable.

**Not included:** proof of who sent it. That needs digital signatures, for example ML-DSA. It would be a good next step.

## 6. The file format

The vault is a JSON file. You can open it in a text editor and see the structure, but not the contents.

| Field | Contents |
|---|---|
| `format`, `version` | Identifies the file. Version 1 today |
| `algorithms` | Name of each algorithm used |
| `kdf` | Argon2id settings and salt |
| `wrapped_private_key` | The key pair, encrypted with the wrap key |
| `sealed_vault_key` | The vault key, encrypted to the key pair |
| `body` | The logins, encrypted with the body key |

Folder names are inside `body`, so they are encrypted too. When you share a login, its folder name is left out, because it could reveal what you are working on.

The version and algorithm names give **crypto agility**: a later version can use a new algorithm and still know how to read old files. The tests include a real version 1 file that must always open.

Saving writes a temporary file and then swaps it into place, so a power cut never leaves half a vault. Before saving, the app checks that no other window has changed the file.

## 7. The web interface

It is a website that only your computer can reach. That still leaves one route for attack: other websites open in the same browser.

| Protection | What it stops |
|---|---|
| Listens on `127.0.0.1` only | Other devices on your Wi-Fi connecting |
| Host name check | DNS rebinding, where a hostile site points its own name at your computer |
| CSRF tokens and `SameSite=Strict` | Other sites submitting forms in your name |
| Content Security Policy | Injected scripts running or sending data away |
| Random token in the cookie | The cookie holds no password, key or login |
| Lock timer in the server | Works even if the tab was closed |

It uses plain `http`. The traffic never leaves your computer, so there is no network for anyone to listen on.

The list of logins is sent to the page without passwords. A password is only fetched when you click Show or Edit. When you click Copy, the app puts it on the clipboard itself where it can, because web pages are not allowed to clear the clipboard while in the background.

> **Interview answer:** "Localhost is not automatically safe, because the browser is shared with every other site. I defended against CSRF and DNS rebinding specifically."

## 8. The Windows app

The app window is Microsoft Edge in "app mode", which hides the tabs and address bar. It shows the same local web interface, so there is still only one interface to maintain. The app then tells Windows to give that window its own icon and taskbar button.

A separate window is also safer than a tab. It runs without your browser extensions, uses InPrivate mode so nothing is kept in a history, and does not offer to save your master password. Closing the window locks the vault.

**Why not a window library?** The first version used one called `pywebview`, started by a small program that pip creates. Windows Smart App Control blocked that program, because it is unsigned and unknown to Microsoft. Asking people to switch off a protection in order to use a password manager would be the wrong trade. So the shortcut now starts Python itself, which is signed, and Python starts Edge, which is signed too.

The encryption libraries are still unsigned files. Smart App Control allows those only because they are widely used and Microsoft's cloud knows them. The automatic test lists them by name, so a new unsigned file cannot slip in unnoticed.

> **Interview answer:** "A security tool should work with the platform's protections. I redesigned the launcher so that it runs with Smart App Control on, and I test that by blocking unsigned code in CI."

## 9. Backups

A backup is an exact copy of the vault file. That file is already encrypted and checked for changes, so a second format would only add things to get wrong.

Restoring is only possible where there is no vault yet, so it can never overwrite one. The app first opens the backup with its password, and only then puts it in place.

> **Interview answer:** "Because the vault file is safe on its own, a backup is just a copy. The care went into restoring: prove that it opens first, and never overwrite."

## 10. Security testing

- **CodeQL** reads the code without running it and follows data from input to risky places.
- **OWASP ZAP** attacks the running app from outside, as a hostile program would.
- **Fuzzing** throws random and damaged input at the parts that read files and messages. The rule it checks is simple: a clear error is fine, a crash or wrong data is not.

A scanner warning is a question, not an answer. ZAP reported SQL injection, but the app has no database. It was misled by a login that repeats its own input. Warnings like that are listed with a reason in `scripts/zap_rules.tsv`, so anyone can disagree.

> **Interview answer:** "I use three tools because they see different things. The skill is in judging the results, so every ignored warning has a written reason."

## 11. Choices I did not make

- **`liboqs-python` for ML-KEM.** Its authors describe it as meant for prototyping, and it can need a compiler to install. The `cryptography` library now includes ML-KEM and installs normally on Windows.
- **A database.** One small file is easier to encrypt as a whole, back up and reason about.
- **A password recovery option.** Any way back in for you is also a way in for someone else.
- **"Unbreakable" or "quantum encryption".** This is post-quantum cryptography: normal software designed to resist quantum computers. Nothing here runs on one.
