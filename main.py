"""Educational messenger base app. No cryptography yet.
Use fictional credentials and messages only: the database stores plaintext.
"""

import sqlite3
from getpass import getpass
from pathlib import Path


DB_PATH = Path(__file__).with_name("messenger.db")


def initialize_database(db):
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY NOT NULL,
            password TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL REFERENCES users(username),
            recipient TEXT NOT NULL REFERENCES users(username),
            content TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    """)
    db.commit()


def register_user(db, username, password):
    if not username or not password:
        return False

    try:
        # TODO: Replace plaintext passwords with salted password hashes.
        db.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, password)
        )
        # TODO: Generate a signing key pair and a Root CA certificate.
        db.commit()
        return True
    except sqlite3.IntegrityError:
        db.rollback()
        return False


def login_user(db, username, password):
    # TODO: Retrieve the password hash and verify the submitted password.
    user = db.execute(
        "SELECT username FROM users WHERE username = ? AND password = ?",
        (username, password)
    ).fetchone()
    return user is not None


def send_message(db, sender, recipient, content):
    if not content.strip():
        return False

    recipient_exists = db.execute(
        "SELECT username FROM users WHERE username = ?", (recipient,)
    ).fetchone()

    if recipient_exists is None:
        return False

    # TODO: Sign the message and its metadata with the sender's private key.
    # TODO: Encrypt the stored message using authenticated encryption.
    db.execute(
        "INSERT INTO messages (sender, recipient, content) VALUES (?, ?, ?)",
        (sender, recipient, content)
    )
    db.commit()
    return True


def get_messages(db, username, sent=False):
    if sent:
        query = """SELECT sender, recipient, content, created_at
                   FROM messages WHERE sender = ? ORDER BY id"""
    else:
        query = """SELECT sender, recipient, content, created_at
                   FROM messages WHERE recipient = ? ORDER BY id"""

    # TODO: Decrypt messages, validate certificates and verify signatures.
    return db.execute(query, (username,)).fetchall()


def display_messages(db, username, sent=False):
    messages = get_messages(db, username, sent)
    print("\n--- Sent messages ---" if sent else "\n--- Inbox ---")

    if not messages:
        print("No messages yet.")

    for sender, recipient, content, created_at in messages:
        print(f"\nFrom: {sender} | To: {recipient} | {created_at} UTC")
        print(content)


def user_menu(db, username):
    while True:
        print(f"\n--- Logged in as {username} ---")
        print("1. Send message\n2. Inbox\n3. Sent messages\n4. Log out")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            recipient = input("Recipient username: ").strip()
            content = input("Message: ")
            if send_message(db, username, recipient, content):
                print("Message sent!")
            else:
                print("Recipient not found or message is empty.")
        elif choice == "2":
            display_messages(db, username)
        elif choice == "3":
            display_messages(db, username, sent=True)
        elif choice == "4":
            return
        else:
            print("Invalid option.")


def main():
    db = sqlite3.connect(DB_PATH)
    try:
        initialize_database(db)
        print("Educational messenger: use fictional data only (no encryption).")

        while True:
            print("\n--- Messenger ---")
            print("1. Register\n2. Login\n3. Exit")
            choice = input("Choose an option: ").strip()

            if choice == "1":
                username = input("Create username: ").strip()
                password = getpass("Create password: ")
                if register_user(db, username, password):
                    print("Account created!")
                else:
                    print("Username already taken or credentials are empty.")
            elif choice == "2":
                username = input("Username: ").strip()
                password = getpass("Password: ")
                if login_user(db, username, password):
                    user_menu(db, username)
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
