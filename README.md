# Python Password Manager

A beginner-friendly password manager built with Python for cybersecurity learning.

## Features

- Encrypts saved passwords using Fernet.
- Derives an encryption key from a master password using PBKDF2HMAC.
- Checks password strength.
- Generates random passwords.
- Saves account details locally in a JSON file.

## Setup

Install the required package:

```bash
py -m pip install cryptography