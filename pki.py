"""Mini-PKI: a Root CA that certifies the users' public keys (X.509)."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import NameOID

from keys import generate_keypair, load_private_key, save_private_key

SIGN = "sign"
ENCRYPT = "encrypt"


class CertificateError(Exception):
    """The certificate must not be trusted."""


def _name(common_name):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Crypto Messenger"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def _key_usage(sign=False, encrypt=False, ca=False):
    return x509.KeyUsage(
        digital_signature=sign, key_encipherment=encrypt,
        key_cert_sign=ca, crl_sign=ca,
        content_commitment=False, data_encipherment=False,
        key_agreement=False, encipher_only=False, decipher_only=False,
    )


def save_certificate(path, cert):
    with open(path, "wb") as file:
        file.write(cert.public_bytes(serialization.Encoding.PEM))


def load_certificate(path):
    with open(path, "rb") as file:
        return x509.load_pem_x509_certificate(file.read())


# --- Root CA ---

def create_root_ca(key_path, cert_path, passphrase):
    """Create the Root CA key and its self-signed certificate."""
    key = generate_keypair()
    name = _name("Messenger Root CA")
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)  # same as the subject: self-signed
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        # path_length=0: this CA may certify users, but not other CAs.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(ca=True), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    save_private_key(key_path, key, passphrase)
    save_certificate(cert_path, cert)


def load_ca_key(key_path, passphrase):
    return load_private_key(key_path, passphrase)


# --- User side: ask for a certificate ---

def create_csr(private_key, username):
    """The CSR is signed by the user's key, proving they own it."""
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name(username))
        .sign(private_key, hashes.SHA256())
    )


# --- CA side: issue the certificate ---

def issue_certificate(csr, username, purpose, ca_key, ca_cert):
    if not csr.is_signature_valid:
        raise CertificateError("the CSR signature is not valid")
    if csr.subject != _name(username):
        raise CertificateError("the CSR is for a different user")
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            _key_usage(sign=purpose == SIGN, encrypt=purpose == ENCRYPT), critical=True
        )
        # Key identifiers: say which key this is, and which CA key signed it.
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )


# --- Verification, done by hand as the assignment asks ---

def _check_signature(cert, issuer_public_key):
    if not isinstance(cert.signature_hash_algorithm, hashes.SHA256):
        raise CertificateError("unexpected hash algorithm")
    try:
        issuer_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,  # the part of the certificate the CA signed
            padding.PKCS1v15(),          # CertificateBuilder's default for RSA
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        raise CertificateError("the signature is not valid") from None


def _check_dates(cert):
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise CertificateError("expired or not valid yet")


def verify_certificate(cert, username, purpose, ca_cert):
    """Check the chain user -> Root CA. Raises CertificateError on any problem."""
    # 1. Root CA: self-signed and in date. We trust it because it is our root.
    _check_signature(ca_cert, ca_cert.public_key())
    _check_dates(ca_cert)
    # 2. User certificate: issued and signed by that Root CA, and in date.
    if cert.issuer != ca_cert.subject:
        raise CertificateError("not issued by our Root CA")
    _check_signature(cert, ca_cert.public_key())
    _check_dates(cert)
    # 3. It belongs to the user we expect...
    if cert.subject != _name(username):
        raise CertificateError("belongs to a different user")
    # 4. ...and is meant for this use.
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    allowed = usage.digital_signature if purpose == SIGN else usage.key_encipherment
    if not allowed:
        raise CertificateError("not meant for this purpose")
