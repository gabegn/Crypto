"""User authentication: salted Scrypt password hashes."""
import os

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def _scrypt(salt):
    """ n=2**17, r=8 needs about 128 MB of memory per guess. """
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)

def hash_password(password):
    """Return (salt, hash). A new random salt is used every time."""
    salt = os.urandom(16)
    return salt, _scrypt(salt).derive(password.encode("utf-8"))


def verify_password(password, salt, password_hash):
    try:
        # verify() compares in constant time.
        _scrypt(salt).verify(password.encode("utf-8"), password_hash)
        return True
    except InvalidKey:
        return False
