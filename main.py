import re
import sqlite3
import uuid
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

import messages
import pki
from auth import hash_password, verify_password
from keys import generate_keypair, load_private_key, save_private_key

DATA = Path(__file__).with_name("data")
MIN_PASSWORD = 12
MESSAGE_FIELDS = ("id", "sender", "recipient", "created_at", "nonce", "ciphertext",
                  "key_for_sender", "key_for_recipient", "signature")


class Session:
    """A logged-in user, with their private keys unlocked in memory only."""

    def __init__(self, username, sign_key, encrypt_key):
        self.username = username
        self.sign_key = sign_key
        self.encrypt_key = encrypt_key


# --- Files ---

def ca_key_path():
    return DATA / "ca" / "root_ca.key.pem"


def ca_cert_path():
    return DATA / "ca" / "root_ca.cert.pem"


def key_path(username, purpose):
    return DATA / "keys" / f"{username}.{purpose}.key.pem"


def cert_path(username, purpose):
    return DATA / "certs" / f"{username}.{purpose}.cert.pem"


def prepare_folders():
    for name in ("ca", "keys", "certs"):
        (DATA / name).mkdir(parents=True, exist_ok=True)
    # Keeps keys and the database out of Git.
    (DATA / ".gitignore").write_text("*\n")


def open_database():
    db = sqlite3.connect(DATA / "messenger.db")
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY NOT NULL,
            salt BLOB NOT NULL,
            password_hash BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY NOT NULL,
            sender TEXT NOT NULL REFERENCES users(username),
            recipient TEXT NOT NULL REFERENCES users(username),
            created_at TEXT NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            key_for_sender BLOB NOT NULL,
            key_for_recipient BLOB NOT NULL,
            signature BLOB NOT NULL
        );
    """)
    db.commit()
    return db


# --- Users ---

def user_exists(db, username):
    return db.execute(
        "SELECT 1 FROM users WHERE username = ?", (username,)
    ).fetchone() is not None


def credentials_problem(db, username, password):
    """Return what is wrong with a new username and password, or None."""
    # Usernames become file names, so only safe characters are allowed.
    if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
        return "Username must be 3-20 characters: a-z, 0-9 or _."
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if user_exists(db, username):
        return "Username already taken."
    return None


def register_user(db, username, password, ca_key):
    problem = credentials_problem(db, username, password)
    if problem:
        raise ValueError(problem)

    ca_cert = pki.load_certificate(ca_cert_path())
    for purpose in (pki.SIGN, pki.ENCRYPT):
        private_key = generate_keypair()
        csr = pki.create_csr(private_key, username)
        cert = pki.issue_certificate(csr, username, purpose, ca_key, ca_cert)
        save_private_key(key_path(username, purpose), private_key, password)
        pki.save_certificate(cert_path(username, purpose), cert)

    # Saved last, so an account never exists without its keys.
    salt, password_hash = hash_password(password)
    db.execute(
        "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
        (username, salt, password_hash)
    )
    db.commit()


def login_user(db, username, password):
    """Return a Session, or None if the username or password is wrong."""
    user = db.execute(
        "SELECT salt, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    if user is None or not verify_password(password, *user):
        return None
    return Session(
        username,
        load_private_key(key_path(username, pki.SIGN), password),
        load_private_key(key_path(username, pki.ENCRYPT), password),
    )


def trusted_public_key(username, purpose):
    """Return a user's public key, only after verifying its certificate."""
    try:
        cert = pki.load_certificate(cert_path(username, purpose))
        ca_cert = pki.load_certificate(ca_cert_path())
    except (OSError, ValueError):
        raise pki.CertificateError("missing or unreadable") from None
    pki.verify_certificate(cert, username, purpose, ca_cert)
    return cert.public_key()


# --- Messages ---

def send_message(db, session, recipient, text):
    if not text.strip() or not user_exists(db, recipient):
        return False
    msg = messages.protect(
        str(uuid.uuid4()), session.username, recipient,
        datetime.now(timezone.utc).isoformat(timespec="seconds"), text,
        session.sign_key,
        trusted_public_key(session.username, pki.ENCRYPT),
        trusted_public_key(recipient, pki.ENCRYPT),
    )
    db.execute(
        f"INSERT INTO messages ({', '.join(MESSAGE_FIELDS)}) "
        f"VALUES ({', '.join('?' * len(MESSAGE_FIELDS))})",
        [msg[field] for field in MESSAGE_FIELDS]
    )
    db.commit()
    return True


def get_messages(db, session, sent=False):
    """Return (message, text, error) for each message; text is None on error."""
    column = "sender" if sent else "recipient"
    rows = db.execute(
        f"SELECT {', '.join(MESSAGE_FIELDS)} FROM messages "
        f"WHERE {column} = ? ORDER BY created_at, rowid", (session.username,)
    ).fetchall()

    results = []
    for row in rows:
        msg = dict(zip(MESSAGE_FIELDS, row))
        try:
            sender_key = trusted_public_key(msg["sender"], pki.SIGN)
            text = messages.open_message(
                msg, session.username, session.encrypt_key, sender_key
            )
            results.append((msg, text, None))
        except pki.CertificateError as error:
            results.append((msg, None, f"sender's certificate: {error}"))
        except messages.MessageError as error:
            results.append((msg, None, str(error)))
    return results


def display_messages(db, session, sent=False):
    print("\n--- Sent messages ---" if sent else "\n--- Inbox ---")
    results = get_messages(db, session, sent)
    if not results:
        print("No messages yet.")
    for msg, text, error in results:
        print(f"\nFrom: {msg['sender']} | To: {msg['recipient']} | {msg['created_at']}")
        if error:
            print(f"[REJECTED] {error}")
        else:
            print(f"[certificate OK, signature OK] {text}")


# --- Menus ---

def new_password(prompt):
    """
    Ask twice for a new password. Returns None if it is not accepted.
    Use of getpass unix command ensures password is not seen as it is typed.
    """
    password = getpass(f"{prompt} (min {MIN_PASSWORD} characters): ")
    if len(password) < MIN_PASSWORD:
        print("Too short.")
    elif password != getpass("Repeat it: "):
        print("They do not match.")
    else:
        return password
    return None


def set_up_root_ca():
    print("First run: creating the Root CA.")
    passphrase = None
    while passphrase is None:
        passphrase = new_password("Choose a Root CA passphrase")
    pki.create_root_ca(ca_key_path(), ca_cert_path(), passphrase)
    print(f"Root CA certificate saved in {ca_cert_path()}")


def register_menu(db):
    username = input("Create username: ").strip()
    password = new_password("Create password")
    if password is None:
        return
    problem = credentials_problem(db, username, password)
    if problem:
        print(problem)
        return
    # Issuing certificates needs the CA's private key, so the CA must approve.
    try:
        ca_key = pki.load_ca_key(ca_key_path(), getpass("Root CA passphrase: "))
    except ValueError:
        print("Wrong Root CA passphrase. Account not created.")
        return
    register_user(db, username, password, ca_key)
    print("Account created, and its certificates were issued by the Root CA.")


def user_menu(db, session):
    while True:
        print(f"\n--- Logged in as {session.username} ---")
        print("1. Send message\n2. Inbox\n3. Sent messages\n4. Log out")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            recipient = input("Recipient username: ").strip()
            text = input("Message: ")
            try:
                if send_message(db, session, recipient, text):
                    print("Message encrypted, signed and sent!")
                else:
                    print("Recipient not found or message is empty.")
            except pki.CertificateError as error:
                print(f"Not sent. Certificate problem: {error}")
        elif choice == "2":
            display_messages(db, session)
        elif choice == "3":
            display_messages(db, session, sent=True)
        elif choice == "4":
            return
        else:
            print("Invalid option.")


def main():
    prepare_folders()
    db = open_database()
    try:
        if not ca_cert_path().exists():
            set_up_root_ca()

        while True:
            print("\n--- Messenger ---")
            print("1. Register\n2. Login\n3. Exit")
            choice = input("Choose an option: ").strip()

            if choice == "1":
                register_menu(db)
            elif choice == "2":
                username = input("Username: ").strip()
                session = login_user(db, username, getpass("Password: "))
                if session:
                    user_menu(db, session)
                else:
                    print("Invalid username or password.")
            elif choice == "3":
                break
            else:
                print("Invalid option.")
    except (KeyboardInterrupt, EOFError):
        print("\nExiting messenger.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
