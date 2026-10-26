from base64 import urlsafe_b64encode
import json
import os
import secrets
import string

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


SALT_FILE = "salt.bin"
CHECK_FILE = "vault_check.bin"
PASSWORDS_FILE = "passwords.json"
PBKDF2_ITERATIONS = 1_200_000


def is_strong_password(password):
    """Require a long password with varied character types."""
    return (
        len(password) >= 12
        and any(char.islower() for char in password)
        and any(char.isupper() for char in password)
        and any(char.isdigit() for char in password)
        and any(not char.isalnum() for char in password)
    )


def derive_key(master_password, salt):
    """Derive a Fernet key from the master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def get_vault_key():
    """Create the vault on first run or unlock it with the master password."""
    salt_exists = os.path.exists(SALT_FILE)
    check_exists = os.path.exists(CHECK_FILE)

    if salt_exists != check_exists:
        raise SystemExit(
            "Vault files are incomplete. Keep salt.bin and vault_check.bin together."
        )

    if not salt_exists:
        print("First run: create a master password for your demo vault.")

        while True:
            master_password = input("Create master password: ")

            if not is_strong_password(master_password):
                print(
                    "Use at least 12 characters, including uppercase and lowercase "
                    "letters, a number, and a symbol."
                )
                continue

            confirmation = input("Confirm master password: ")
            if master_password != confirmation:
                print("The passwords do not match. Try again.")
                continue

            salt = os.urandom(16)
            key = derive_key(master_password, salt)

            with open(SALT_FILE, "wb") as file:
                file.write(salt)

            check_token = Fernet(key).encrypt(b"password-manager-vault-check")
            with open(CHECK_FILE, "wb") as file:
                file.write(check_token)

            print("Master password created.")
            return key

    with open(SALT_FILE, "rb") as file:
        salt = file.read()

    with open(CHECK_FILE, "rb") as file:
        check_token = file.read()

    while True:
        master_password = input("Master password: ")
        key = derive_key(master_password, salt)

        try:
            if Fernet(key).decrypt(check_token) == b"password-manager-vault-check":
                return key
        except InvalidToken:
            pass

        print("Incorrect master password. Try again, or press Ctrl+C to exit.")


def encrypt_password(password, key):
    """Encrypt a password before saving it."""
    return Fernet(key).encrypt(password.encode("utf-8")).decode("utf-8")


def decrypt_password(encrypted, key):
    """Decrypt a saved password for display."""
    return Fernet(key).decrypt(encrypted.encode("utf-8")).decode("utf-8")


def generate_strong_password(length=16):
    """Generate a password using Python's secure random generator."""
    characters = string.ascii_letters + string.digits + string.punctuation

    while True:
        password = "".join(secrets.choice(characters) for _ in range(length))
        if is_strong_password(password):
            return password


def main():
    key = get_vault_key()

    if not os.path.exists(PASSWORDS_FILE):
        with open(PASSWORDS_FILE, "w", encoding="utf-8") as file:
            json.dump({}, file)

    while True:
        choice = input(
            "\nChoose: [A]dd, [G]enerate, [V]iew, [Q]uit: "
        ).lower()

        if choice == "q":
            break

        elif choice == "g":
            print(f"Generated password: {generate_strong_password()}")

        elif choice == "a":
            site = input("Website: ")
            user = input("Username: ")

            while True:
                password = input("Password: ")

                if is_strong_password(password):
                    print("Password strength: Strong")
                    break

                print(
                    "Weak password. Use at least 12 characters, including "
                    "uppercase and lowercase letters, a number, and a symbol."
                )

            encrypted_password = encrypt_password(password, key)

            with open(PASSWORDS_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)

            data[site] = {
                "username": user,
                "password": encrypted_password,
            }

            with open(PASSWORDS_FILE, "w", encoding="utf-8") as file:
                json.dump(data, file, indent=4)

            print("Password saved successfully!")

        elif choice == "v":
            with open(PASSWORDS_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)

            for site, info in data.items():
                print(f"\nWebsite: {site}")
                print(f"Username: {info['username']}")
                print(f"Password: {decrypt_password(info['password'], key)}")

        else:
            print("Invalid choice! Please select A, G, V, or Q.")


if __name__ == "__main__":
    main()