import pytest
import json
from cryptography.fernet import InvalidToken
from project import (
    derive_key, encrypt_password, decrypt_password,
    generate_strong_password, is_strong_password,
)

@pytest.fixture(scope="module")
def key():
    return derive_key("DemoMaster123!", b"0123456789abcdef")

def test_encryption_decryption(key):
    original = "MySecret123!"
    encrypted = encrypt_password(original, key)
    assert encrypted != original
    assert decrypt_password(encrypted, key) == original

def test_add_and_retrieve_password(key, tmp_path):
    path = tmp_path / "passwords.json"
    password = "TestPassword123!"
    path.write_text(json.dumps({"demo.example": {
        "username": "demo_user",
        "password": encrypt_password(password, key),
    }}), encoding="utf-8")
    assert password not in path.read_text(encoding="utf-8")
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert decrypt_password(stored["demo.example"]["password"], key) == password

def test_wrong_master_password(key):
    other = derive_key("WrongMaster123!", b"0123456789abcdef")
    with pytest.raises(InvalidToken):
        decrypt_password(encrypt_password("TestPassword123!", key), other)

def test_strength():
    assert is_strong_password("DemoPassword123!")
    assert not is_strong_password("weak")

def test_generated_password():
    for _ in range(10):
        password = generate_strong_password()
        assert len(password) == 16
        assert is_strong_password(password)
