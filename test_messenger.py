"""Run with: python -m unittest -v   (uses a temporary folder, not your data)"""
import shutil
import tempfile
import unittest
from pathlib import Path

import main
import pki
from keys import generate_keypair, load_private_key

PASSWORD = "correct horse battery"
CA_PASSPHRASE = "root ca passphrase"


class MessengerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.old_data = main.DATA
        main.DATA = Path(cls.folder)
        main.prepare_folders()
        cls.db = main.open_database()
        pki.create_root_ca(main.ca_key_path(), main.ca_cert_path(), CA_PASSPHRASE)
        cls.ca_key = pki.load_ca_key(main.ca_key_path(), CA_PASSPHRASE)
        for name in ("alice", "bob", "mallory"):
            main.register_user(cls.db, name, PASSWORD, cls.ca_key)
        cls.alice, cls.bob, cls.mallory = (
            main.login_user(cls.db, n, PASSWORD) for n in ("alice", "bob", "mallory"))

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        main.DATA = cls.old_data
        shutil.rmtree(cls.folder)

    def setUp(self):
        self.db.execute("DELETE FROM messages")
        self.assertTrue(main.send_message(self.db, self.alice, "bob", "meet at 5, señor"))

    def inbox(self):
        return main.get_messages(self.db, self.bob)[0]

    def replace_cert(self, username, purpose, cert):
        path = main.cert_path(username, purpose)
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        pki.save_certificate(path, cert)

    # Authentication and keys
    def test_wrong_password_and_unknown_user(self):
        self.assertIsNone(main.login_user(self.db, "alice", "wrong password!"))
        self.assertIsNone(main.login_user(self.db, "nobody", PASSWORD))

    def test_same_password_gives_different_hashes(self):
        hashes = self.db.execute("SELECT password_hash FROM users").fetchall()
        self.assertEqual(len(set(hashes)), 3)

    def test_bad_registrations(self):
        for name, password in (("alice", PASSWORD), ("../evil", PASSWORD), ("carol", "short")):
            with self.assertRaises(ValueError):
                main.register_user(self.db, name, password, self.ca_key)

    def test_private_keys_are_encrypted_on_disk(self):
        for path in (main.ca_key_path(), main.key_path("alice", pki.SIGN)):
            self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", path.read_bytes())
            with self.assertRaises(ValueError):
                load_private_key(path, "wrong password!")

    # Messages
    def test_both_people_can_read_it(self):
        self.assertEqual(self.inbox()[1], "meet at 5, señor")
        self.assertEqual(main.get_messages(self.db, self.alice, sent=True)[0][1],
                         "meet at 5, señor")

    def test_plaintext_is_not_stored(self):
        self.assertNotIn(b"meet at 5", (main.DATA / "messenger.db").read_bytes())

    def test_any_changed_field_is_rejected(self):
        for field in ("nonce", "ciphertext", "key_for_sender", "key_for_recipient", "signature"):
            with self.subTest(field):
                value = self.db.execute(f"SELECT {field} FROM messages").fetchone()[0]
                bad = bytes([value[0] ^ 1]) + value[1:]
                self.db.execute(f"UPDATE messages SET {field} = ?", (bad,))
                self.assertIsNone(self.inbox()[1])
                self.assertIn("signature", self.inbox()[2])
                self.db.execute(f"UPDATE messages SET {field} = ?", (value,))
        self.db.execute("UPDATE messages SET created_at = '2020-01-01T00:00:00+00:00'")
        self.assertIn("signature", self.inbox()[2])

    def test_forged_sender_is_rejected(self):
        main.send_message(self.db, self.mallory, "bob", "send me money")
        self.db.execute("UPDATE messages SET sender = 'alice' WHERE sender = 'mallory'")
        results = main.get_messages(self.db, self.bob)
        self.assertEqual([r[1] for r in results].count(None), 1)

    # Certificates
    def test_certificate_from_a_fake_ca_is_rejected(self):
        fake_key, fake_cert = main.DATA / "fake.key", main.DATA / "fake.cert"
        pki.create_root_ca(fake_key, fake_cert, CA_PASSPHRASE)  # same CA name!
        key = generate_keypair()
        cert = pki.issue_certificate(
            pki.create_csr(key, "bob"), "bob", pki.ENCRYPT,
            pki.load_ca_key(fake_key, CA_PASSPHRASE), pki.load_certificate(fake_cert))
        self.replace_cert("bob", pki.ENCRYPT, cert)
        with self.assertRaisesRegex(pki.CertificateError, "signature"):
            main.send_message(self.db, self.alice, "bob", "secret")

    def test_another_users_certificate_is_rejected(self):
        self.replace_cert("bob", pki.ENCRYPT,
                          pki.load_certificate(main.cert_path("mallory", pki.ENCRYPT)))
        with self.assertRaisesRegex(pki.CertificateError, "different user"):
            main.send_message(self.db, self.alice, "bob", "secret")

    def test_certificate_for_the_wrong_purpose_is_rejected(self):
        self.replace_cert("bob", pki.ENCRYPT,
                          pki.load_certificate(main.cert_path("bob", pki.SIGN)))
        with self.assertRaisesRegex(pki.CertificateError, "purpose"):
            main.send_message(self.db, self.alice, "bob", "secret")

    def test_csr_for_another_user_is_refused(self):
        csr = pki.create_csr(generate_keypair(), "mallory")
        with self.assertRaises(pki.CertificateError):
            pki.issue_certificate(csr, "bob", pki.SIGN, self.ca_key,
                                  pki.load_certificate(main.ca_cert_path()))


if __name__ == "__main__":
    unittest.main()
