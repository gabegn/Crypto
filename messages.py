"""Message protection: AES-256-GCM + RSA-OAEP (hybrid encryption) and RSA-PSS."""
import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class MessageError(Exception):
    """The message was altered, forged, or cannot be decrypted."""


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
    )


def _pss():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
    )


def _to_bytes(fields):
    # Always gives the same bytes for the same fields, so the signature
    # can be checked later from what is stored in the database.
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _metadata(msg):
    return _to_bytes({k: msg[k] for k in ("id", "sender", "recipient", "created_at")})


def _signed_bytes(msg):
    """Everything in the message except the signature itself."""
    fields = {k: msg[k] for k in ("id", "sender", "recipient", "created_at")}
    for k in ("nonce", "ciphertext", "key_for_sender", "key_for_recipient"):
        fields[k] = msg[k].hex()
    return _to_bytes(fields)


def protect(msg_id, sender, recipient, created_at, text,
            sender_sign_key, sender_encrypt_public, recipient_encrypt_public):
    """Encrypt the text, then sign the result. Returns the fields to store."""
    msg = {"id": msg_id, "sender": sender, "recipient": recipient,
           "created_at": created_at}

    aes_key = AESGCM.generate_key(bit_length=256)  # new key for every message
    msg["nonce"] = os.urandom(12)
    # The metadata is authenticated (associated data) but not encrypted.
    msg["ciphertext"] = AESGCM(aes_key).encrypt(
        msg["nonce"], text.encode("utf-8"), _metadata(msg)
    )
    # The AES key is encrypted twice, so both people can read the message.
    msg["key_for_sender"] = sender_encrypt_public.encrypt(aes_key, _oaep())
    msg["key_for_recipient"] = recipient_encrypt_public.encrypt(aes_key, _oaep())

    msg["signature"] = sender_sign_key.sign(_signed_bytes(msg), _pss(), hashes.SHA256())
    return msg


def open_message(msg, username, encrypt_key, sender_sign_public):
    """Verify the signature first, and only then decrypt."""
    try:
        sender_sign_public.verify(
            msg["signature"], _signed_bytes(msg), _pss(), hashes.SHA256()
        )
    except InvalidSignature:
        raise MessageError("the signature is not valid") from None

    field = "key_for_sender" if username == msg["sender"] else "key_for_recipient"
    try:
        aes_key = encrypt_key.decrypt(msg[field], _oaep())
        text = AESGCM(aes_key).decrypt(msg["nonce"], msg["ciphertext"], _metadata(msg))
    except (ValueError, InvalidTag):
        raise MessageError("the message cannot be decrypted") from None
    return text.decode("utf-8")
