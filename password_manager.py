#!/usr/bin/env python3
"""Basic CLI Password Manager using Fernet symmetric encryption.

Features:
- Initialize vault protected by master password
- Add credentials (site, username, password)
- List / search credentials
- Securely derive key from master password using PBKDF2HMAC
"""
import os
import json
import getpass
from cryptography.fernet import Fernet
from base64 import urlsafe_b64encode
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

VAULT_FILE = 'vault.bin'
SALT_FILE = '.vault_salt'

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet key from password and salt using PBKDF2HMAC."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend()
    )
    return urlsafe_b64encode(kdf.derive(password.encode()))

def init_vault():
    if os.path.exists(VAULT_FILE):
        print('Vault already exists. Use the existing master password to unlock.')
        return
    password = getpass.getpass('Create a master password: ')
    confirm = getpass.getpass('Confirm master password: ')
    if password != confirm:
        print('Passwords did not match. Aborting.')
        return
    # generate salt
    salt = os.urandom(16)
    with open(SALT_FILE, 'wb') as f:
        f.write(salt)
    key = derive_key(password, salt)
    f = Fernet(key)
    empty = json.dumps([]).encode()
    token = f.encrypt(empty)
    with open(VAULT_FILE, 'wb') as vf:
        vf.write(token)
    print('Vault created and initialized. Never forget your master password!')

def load_vault():
    if not os.path.exists(VAULT_FILE) or not os.path.exists(SALT_FILE):
        print('Vault not found. Please initialize first (option 1).')
        return None, None
    password = getpass.getpass('Enter master password: ')
    with open(SALT_FILE, 'rb') as f:
        salt = f.read()
    try:
        key = derive_key(password, salt)
        fernet = Fernet(key)
        with open(VAULT_FILE, 'rb') as vf:
            data = vf.read()
        decrypted = fernet.decrypt(data)
        entries = json.loads(decrypted.decode())
        return entries, key
    except Exception as e:
        print('Failed to unlock vault: Incorrect password or corrupt vault.')
        return None, None

def save_vault(entries, key):
    f = Fernet(key)
    token = f.encrypt(json.dumps(entries).encode())
    with open(VAULT_FILE, 'wb') as vf:
        vf.write(token)

def add_entry(entries):
    site = input('Site name (e.g., example.com): ').strip()
    username = input('Username / email: ').strip()
    pwd = getpass.getpass('Password (will be hidden): ').strip()
    entries.append({'site': site, 'username': username, 'password': pwd})
    print('Entry added.')

def list_entries(entries):
    if not entries:
        print('No entries in vault.')
        return
    for i, e in enumerate(entries, 1):
        print(f"{i}. {e['site']} - {e['username']}")

def view_entry(entries):
    idx = input('Enter entry number to view (or blank to cancel): ').strip()
    if not idx:
        return
    try:
        i = int(idx) - 1
        e = entries[i]
        print('--- ENTRY ---')
        print('Site:', e['site'])
        print('Username:', e['username'])
        print('Password:', e['password'])
    except Exception:
        print('Invalid entry number.')

def search_entries(entries):
    term = input('Search site name: ').strip().lower()
    results = [e for e in entries if term in e['site'].lower()]
    if not results:
        print('No matching entries.')
        return
    for i, e in enumerate(results, 1):
        print(f"{i}. {e['site']} - {e['username']}")

def main_menu():
    print('\n== Simple Password Manager ==')
    print('1) Initialize vault (create master password)')
    print('2) Unlock vault / List entries')
    print('3) Add new entry')
    print('4) View entry (by index)')
    print('5) Search by site')
    print('6) Exit')

def main():
    while True:
        main_menu()
        choice = input('Choose an option: ').strip()
        if choice == '1':
            init_vault()
        elif choice == '2':
            entries, key = load_vault()
            if entries is not None:
                list_entries(entries)
        elif choice == '3':
            entries, key = load_vault()
            if entries is not None:
                add_entry(entries)
                save_vault(entries, key)
        elif choice == '4':
            entries, key = load_vault()
            if entries is not None:
                list_entries(entries)
                view_entry(entries)
        elif choice == '5':
            entries, key = load_vault()
            if entries is not None:
                search_entries(entries)
        elif choice == '6':
            print('Goodbye!')
            break
        else:
            print('Invalid choice.')
if __name__ == '__main__':
    main()
