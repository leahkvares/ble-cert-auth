"""Certificate authority and certificate verification for the BLE testbed."""
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

class AuthError(Exception):
    pass

class CertificateAuthority:
    def __init__(self, name="BLE Test Root CA"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(self.key, hashes.SHA256()))

    def issue(self, device_name, public_key, valid_from=None, days=30):
        now = valid_from or datetime.now(timezone.utc)
        return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_name)]))
            .issuer_name(self.cert.subject).public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(self.key, hashes.SHA256()))

def verify_certificate(cert, trusted_ca_cert, expected_name, revoked_serials=()):
    """Raise AuthError unless cert is a valid, unrevoked device cert for expected_name."""
    try:
        trusted_ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                            ec.ECDSA(cert.signature_hash_algorithm))
    except Exception:
        raise AuthError("certificate not signed by trusted CA")
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise AuthError("certificate expired or not yet valid")
    if cert.serial_number in revoked_serials:
        raise AuthError("certificate revoked")
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise AuthError("CA certificate presented as device certificate")
    if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
        raise AuthError("certificate not allowed to sign")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if cn != expected_name:
        raise AuthError(f"identity mismatch: expected {expected_name!r}, got {cn!r}")
