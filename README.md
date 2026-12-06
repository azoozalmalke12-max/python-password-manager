# Python Password Manager

A student cybersecurity project demonstrating encrypted password storage, password generation, and master-password authentication.

## Web demo

Open [the GitHub Pages demo](https://azoozalmalke12-max.github.io/python-password-manager/) once Pages is enabled, or serve `index.html` locally:

```bash
python -m http.server 8000
```

Open http://localhost:8000 in a modern browser. The web edition uses Web Crypto (PBKDF2-SHA256 with 1,200,000 iterations and AES-256-GCM). It encrypts the entire vault locally in browser storage, with no backend or account synchronization. It is a separate browser adaptation, not a Python runtime or a Fernet-compatible vault.

## Python CLI

```bash
python -m pip install -r requirements.txt
python project.py
```

Create a master password on the first run. Use A to add an entry, G to generate a strong password, V to view entries and Q to quit. The CLI uses PBKDF2HMAC and Fernet. Account names and website names are stored as plaintext metadata in the CLI JSON file; passwords are encrypted.

## Tests

```bash
python -m pytest -q
```

## Safety and limitations

Educational demo only. Use fictional credentials, not real passwords. The CLI currently accepts the master password as visible terminal input. Local vault files are excluded via .gitignore. Never commit passwords, salt/check files or keys. Clearing browser storage deletes the web vault. There is no password recovery, security audit, or cross-device synchronization.
