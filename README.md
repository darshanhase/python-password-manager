# Python Password Manager (Basic CLI)

## Overview
A small, secure, command-line password manager that stores credentials encrypted using **Fernet (symmetric AES)** from the `cryptography` library. It uses a master password to derive an encryption key (PBKDF2HMAC) and stores encrypted data in `vault.bin`.

This Basic version supports:
- Create a new vault (first run) protected by a master password
- Add new credentials (site, username, password)
- View stored credentials (after entering master password)
- Search credentials by site name (case-insensitive)
- Export encrypted vault (vault.bin) — safe to push to GitHub only if you DO NOT share the master password

## Files
- `password_manager.py` — Main CLI program
- `requirements.txt` — Python dependencies
- `README.md` — This file

## Quick Start
1. Create & activate a virtual environment (recommended):
```bash
python3 -m venv venv
source venv/bin/activate       # macOS / Linux
venv\Scripts\activate        # Windows PowerShell
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Run the password manager:
```bash
python password_manager.py
```

## Notes
- The vault file (`vault.bin`) is binary encrypted. If you lose the master password, you cannot recover the stored credentials.
- This project is for educational purposes. Do not store sensitive production secrets here.
