"""RSA key pairs: generation, encrypted storage and loading."""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def generate_keypair():
    # 3072-bit RSA gives roughly 128-bit security.
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _pem_password(password, salt):
    # The key derivation built into encrypted PEM files is fast to guess
    # against, so the password goes through Scrypt first. This salt is not the
    # login salt, so the stored login hash does not reveal this value.
    kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
    return kdf.derive(password.encode("utf-8")).hex().encode("ascii")


def save_private_key(path, private_key, password):
    """Write the key as encrypted PKCS8 PEM, with its salt in a file beside it."""
    salt = os.urandom(16)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            _pem_password(password, salt)
        ),
    )
    with open(path, "wb") as file:
        file.write(pem)
    with open(f"{path}.salt", "wb") as file:
        file.write(salt)


def load_private_key(path, password):
    """Raises ValueError if the password is wrong."""
    with open(f"{path}.salt", "rb") as file:
        salt = file.read()
    with open(path, "rb") as file:
        pem = file.read()
    return serialization.load_pem_private_key(pem, _pem_password(password, salt))
