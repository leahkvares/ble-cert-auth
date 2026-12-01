"""Certificate-based authentication layer that runs over GATT after Bumble pairing.

Protocol (Alice = initiator / GATT client, Bob = responder / GATT server):
  1. Pair with Bumble's Security Manager; both sides keep the LTK.
  2. Alice reads Bob's certificate and verifies it.
  3. Alice writes nonce nA.
  4. Bob signs "BLE-CERT-AUTH-v1|R|" + nA + nB + bind and caches nB + signature.
  5. Alice reads and verifies that response.
  6. Alice writes her certificate + signature over "BLE-CERT-AUTH-v1|I|" + nA + nB + bind.
  7. Bob verifies Alice; 8. Alice reads the status (1 = mutual authentication).
In unbound mode `bind` is empty; in bound mode it is HKDF-SHA256(LTK).
"""
import os
import struct
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from bumble.device import Peer
from bumble.gatt import Characteristic, CharacteristicValue, Service

from certificate_authority import AuthError, verify_certificate

SERVICE_UUID   = "6E4C0001-8D1A-4B7E-9C3F-2A5B7D9E1F00"
CERT_UUID      = "6E4C0002-8D1A-4B7E-9C3F-2A5B7D9E1F00"   # read:  responder certificate (DER)
CHALLENGE_UUID = "6E4C0003-8D1A-4B7E-9C3F-2A5B7D9E1F00"   # write: initiator nonce nA (16 B)
RESPONSE_UUID  = "6E4C0004-8D1A-4B7E-9C3F-2A5B7D9E1F00"   # read:  nB (16 B) + responder signature
PROOF_UUID     = "6E4C0005-8D1A-4B7E-9C3F-2A5B7D9E1F00"   # write: 2-byte len + initiator cert + signature
STATUS_UUID    = "6E4C0006-8D1A-4B7E-9C3F-2A5B7D9E1F00"   # read:  1 if responder accepted initiator


def binding_value(mode, ltk):
    """Unbound: nothing. Bound: a one-way value derived from this link's LTK."""
    if mode == "unbound":
        return b""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"BLE-CERT-BIND-v1").derive(ltk)


def transcript(role, n_a, n_b, bind):
    """The bytes each side signs. role is b"R" (responder) or b"I" (initiator)."""
    return b"BLE-CERT-AUTH-v1|" + role + b"|" + n_a + n_b + bind


def sign(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def verify_signature(cert, sig, data):
    try:
        cert.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
    except Exception:
        raise AuthError("signature does not verify")


class CertIdentity:
    """What a device holds: private key, certificate, trusted CA, mode, revocation list."""

    def __init__(self, name, key, cert, trusted_ca_cert, mode="bound", revoked=()):
        self.name, self.key, self.cert, self.ca = name, key, cert, trusted_ca_cert
        self.mode, self.revoked = mode, set(revoked)


def track_ltk(connection):
    """Save the connection's LTK when pairing completes (bound mode needs it)."""
    if getattr(connection, "_ltk_tracked", False):
        return
    connection._ltk_tracked = True

    def on_pairing(keys):
        # LE Secure Connections uses keys.ltk; LE Legacy Pairing distributes ltk_peripheral/ltk_central.
        k = keys.ltk or keys.ltk_peripheral or keys.ltk_central
        connection.cert_ltk = k.value

    connection.on("pairing", on_pairing)


class CertResponder:
    """GATT server side (e.g. Bob's watch): answers challenges and checks the initiator's proof."""

    def __init__(self, device, identity, expected_initiator):
        self.id, self.expected = identity, expected_initiator
        self.state = {}                                   # per connection handle
        rd = Characteristic.READABLE | Characteristic.READ_REQUIRES_ENCRYPTION
        wr = Characteristic.WRITEABLE | Characteristic.WRITE_REQUIRES_ENCRYPTION
        R, W = Characteristic.Properties.READ, Characteristic.Properties.WRITE
        device.add_service(Service(SERVICE_UUID, [
            Characteristic(CERT_UUID, R, rd, CharacteristicValue(read=self.read_cert)),
            Characteristic(CHALLENGE_UUID, W, wr, CharacteristicValue(write=self.write_challenge)),
            Characteristic(RESPONSE_UUID, R, rd, CharacteristicValue(read=self.read_response)),
            Characteristic(PROOF_UUID, W, wr, CharacteristicValue(write=self.write_proof)),
            Characteristic(STATUS_UUID, R, rd, CharacteristicValue(read=self.read_status)),
        ]))
        device.on("connection", track_ltk)

    def read_cert(self, conn):
        return self.id.cert.public_bytes(serialization.Encoding.DER)

    def write_challenge(self, conn, value):
        # Build the response once. ATT long reads call read_response once per piece, and
        # ECDSA signatures are randomized, so signing inside the read would mix signatures.
        n_a, n_b = bytes(value), os.urandom(16)
        bind = binding_value(self.id.mode, getattr(conn, "cert_ltk", b""))
        self.state[conn.handle] = {
            "nA": n_a, "nB": n_b, "ok": False,
            "resp": n_b + sign(self.id.key, transcript(b"R", n_a, n_b, bind)),
        }

    def read_response(self, conn):
        return self.state[conn.handle]["resp"]

    def write_proof(self, conn, value):
        s = self.state[conn.handle]
        value = bytes(value)
        n = struct.unpack("<H", value[:2])[0]
        bind = binding_value(self.id.mode, getattr(conn, "cert_ltk", b""))
        try:
            cert = x509.load_der_x509_certificate(value[2:2 + n])
            verify_certificate(cert, self.id.ca, self.expected, self.id.revoked)
            verify_signature(cert, value[2 + n:], transcript(b"I", s["nA"], s["nB"], bind))
            s["ok"] = True
        except (AuthError, ValueError) as e:
            s["ok"], s["error"] = False, str(e)

    def read_status(self, conn):
        return bytes([1 if self.state.get(conn.handle, {}).get("ok") else 0])


async def authenticate(connection, identity, expected_responder, policy="strict"):
    """GATT client side (e.g. Alice's phone). Returns a result dict or raises AuthError."""
    t0 = time.perf_counter()
    peer = Peer(connection)
    services = await peer.discover_service(SERVICE_UUID)
    if not services:
        if policy == "permissive":
            return {"result": "fell back to Just Works (no certificate service)",
                    "authenticated": False, "fallback": True}
        raise AuthError("peer offers no certificate service (strict policy)")
    chars = {c.uuid.to_hex_str().upper(): c
             for c in await peer.discover_characteristics(service=services[0])}
    char = lambda uuid: chars[uuid.replace("-", "")]

    cert = x509.load_der_x509_certificate(bytes(await peer.read_value(char(CERT_UUID))))
    verify_certificate(cert, identity.ca, expected_responder, identity.revoked)

    n_a = os.urandom(16)
    await peer.write_value(char(CHALLENGE_UUID), n_a, with_response=True)
    resp = bytes(await peer.read_value(char(RESPONSE_UUID)))
    n_b, sig_b = resp[:16], resp[16:]
    bind = binding_value(identity.mode, getattr(connection, "cert_ltk", b""))
    verify_signature(cert, sig_b, transcript(b"R", n_a, n_b, bind))

    my_cert = identity.cert.public_bytes(serialization.Encoding.DER)
    proof = (struct.pack("<H", len(my_cert)) + my_cert
             + sign(identity.key, transcript(b"I", n_a, n_b, bind)))
    await peer.write_value(char(PROOF_UUID), proof, with_response=True)
    if (await peer.read_value(char(STATUS_UUID)))[0] != 1:
        raise AuthError("responder rejected our proof")

    return {"result": "mutually authenticated", "authenticated": True,
            "ms": (time.perf_counter() - t0) * 1e3,
            "cert_bytes": len(my_cert), "proof_bytes": len(proof)}
