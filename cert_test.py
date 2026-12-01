"""
Certificate-based mutual authentication over an L2CAP channel, and every legitimate
and attack scenario for it. Each scenario writes a pcap to results/, and the summary
goes to results/results.csv.

    python cert_test.py

Modes:
    unbound  each device signs only the peer's challenge (the original design)
    bound    each signature also covers a value derived from the link's LTK, so a
             signature made on one link fails on any other link (stops relay MITM)
"""
import asyncio
import csv
import logging
import os
import sys
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from bumble.l2cap import LeCreditBasedChannelSpec
from bumble.link import LocalLink
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper

from build_devices import make_devices
import pair_devices

PSM = 0x00F1 # indicate a custom service is communicating
MSG_CERT, MSG_CHALLENGE, MSG_RESPONSE, MSG_ERROR = 1, 2, 3, 4 # Cert, random challenge, signature, rejection notice
TIMEOUT_SECONDS = 5.0
ALICE, BOB = "Alice's phone", "Bob's watch"
NO_IO = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT
RESULTS = "results"

class AuthError(Exception):
    pass

# --------------------------------------------------------------------------- keys and signatures
def generate_key(algorithm):
    """RSA-2048 (the original choice) or ECDSA P-256 (smaller certificates and signatures)."""
    if algorithm == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if algorithm == "ecdsa":
        return ec.generate_private_key(ec.SECP256R1())
    raise ValueError(f"Unknown algorithm {algorithm!r}")

def sign_with(private_key, data):
    if isinstance(private_key, rsa.RSAPrivateKey):
        return private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

def verify_with(public_key, signature, data):
    """Raise InvalidSignature unless signature is valid over data."""
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    else:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))

# --------------------------------------------------------------------------- certificates
class CertificateAuthority:
    def __init__(self, name="BLE Test Root CA", algorithm="rsa"):
        self.algorithm = algorithm
        self.private_key = generate_key(algorithm)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        self.certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self.private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(self.private_key, hashes.SHA256())
        )

    def issue_certificate(self, device_name, public_key, not_before=None, days=30):
        now = not_before or datetime.now(timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_name)]))
            .issuer_name(self.certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=None, decipher_only=None,
                ),
                critical=True,
            )
            .sign(self.private_key, hashes.SHA256())
        )

class Device:
    """A device's credentials: private key, certificate, trusted CA, revoked serial numbers."""
    def __init__(self, name, ca, revoked_serials=()):
        self.name = name
        self.private_key = generate_key(ca.algorithm)
        self.certificate = ca.issue_certificate(name, self.private_key.public_key())
        self.trusted_ca = ca.certificate
        self.revoked_serials = set(revoked_serials)

    @property
    def cert_der(self):
        return self.certificate.public_bytes(serialization.Encoding.DER)

    def sign(self, data):
        return sign_with(self.private_key, data)

    def verify_peer_certificate(self, der, expected_name):
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError as e:
            raise AuthError(f"Malformed certificate: {e}")

        # Check CA name and correct signature
        try:
            cert.verify_directly_issued_by(self.trusted_ca)
        except (InvalidSignature, ValueError, TypeError):
            raise AuthError("Certificate signature does not verify under a trusted CA")

        # Check still valid and not revoked
        now = datetime.now(timezone.utc)
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise AuthError("Certificate expired or not yet valid")
        if cert.serial_number in self.revoked_serials:
            raise AuthError("Certificate has been revoked")

        try:
            basic_constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as e:
            raise AuthError(f"Missing required extension: {e.oid}")
        if basic_constraints.ca:
            raise AuthError("Peer presented a CA certificate")
        if not key_usage.digital_signature:
            raise AuthError("Certificate cannot authenticate signatures")

        # Bind idenity
        common_name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        if common_name != expected_name:
            raise AuthError(f"Unexpected device identity: got {common_name!r}, expected {expected_name!r}")
        return cert

# --------------------------------------------------------------------------- protocol
def binding_value(mode, ltk):
    """Unbound: nothing. Bound: a one-way value derived from this link's Long Term Key."""
    if mode == "unbound":
        return b""
    if mode != "bound":
        raise ValueError(f"Unknown mode {mode!r}")
    if ltk is None:
        raise AuthError("Bound mode needs the link's LTK: pair first or use mode='unbound'")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"BLE-CERT-BIND-v1").derive(ltk)

def transcript(role, challenge, bind):
    """The bytes a device signs. role is b"I" (initiator) or b"R" (responder)."""
    return b"BLE-CERT-AUTH-v1|" + role + b"|" + challenge + bind

class CertAuthSession:
    def __init__(self, identity, expected_peer, channel, mode="bound", ltk=None):
        self.identity = identity
        self.expected_peer = expected_peer
        self.channel = channel
        self.mode = mode
        self.ltk = ltk
        self.role = b"R"    # start() switches the initiator to b"I"
        self.peer_cert = None
        self.my_challenge = None
        self.sent_cert = False
        self.sent_error = False
        self.bytes_sent = 0
        self.sent = []      # (msg_type, payload) of every message sent
        self.result = asyncio.get_running_loop().create_future()
        channel.sink = self._on_sdu

    @property
    def peer_role(self):
        return b"I" if self.role == b"R" else b"R"

    def _send(self, msg_type, payload=b""):
        sdu = bytes([msg_type]) + payload
        self.bytes_sent += len(sdu)
        self.sent.append((msg_type, payload))
        self.channel.write(sdu)

    def _send_cert(self):
        if not self.sent_cert:
            self.sent_cert = True
            self._send(MSG_CERT, self.identity.cert_der)

    def start(self):
        self.role = b"I"
        self._send_cert()

    def _on_sdu(self, sdu):
        try:
            self._handle(sdu[0], bytes(sdu[1:]))
        except Exception as e:
            error = e if isinstance(e, AuthError) else AuthError(f"{type(e).__name__}: {e}")
            if not self.result.done():
                self.result.set_exception(error)
            # Tell the peer it was rejected (once), unless this was the peer's own rejection.
            if sdu[0] != MSG_ERROR and not self.sent_error:
                self.sent_error = True
                self._send(MSG_ERROR, str(error).encode()[:200])

    def _handle(self, msg_type, payload):
        if msg_type == MSG_CERT:
            self._send_cert()
            self.peer_cert = self.identity.verify_peer_certificate(payload, self.expected_peer)
            self.my_challenge = os.urandom(32)
            self._send(MSG_CHALLENGE, self.my_challenge)

        elif msg_type == MSG_CHALLENGE:
            # Sign only for a peer whose certificate already checked out. Signing earlier
            # would let anyone use this device as a signing oracle.
            if self.peer_cert is None:
                raise AuthError("Challenge received before the peer's certificate was verified")
            bind = binding_value(self.mode, self.ltk)
            self._send(MSG_RESPONSE, self.identity.sign(transcript(self.role, payload, bind)))

        elif msg_type == MSG_RESPONSE:
            if self.peer_cert is None or self.my_challenge is None:
                raise AuthError("Response received before certificate was verified")
            bind = binding_value(self.mode, self.ltk)
            try:
                verify_with(self.peer_cert.public_key(), payload,
                            transcript(self.peer_role, self.my_challenge, bind))
            except InvalidSignature:
                raise AuthError("Challenge-response failed (signature does not match this challenge and link)")
            if not self.result.done():
                self.result.set_result(self.expected_peer)

        elif msg_type == MSG_ERROR:
            raise AuthError(f"Peer rejected authentication: {payload.decode(errors='replace')}")
        else:
            raise AuthError(f"Unknown message type {msg_type}")

class CertServer:
    """Accepts certificate-authentication channels on a device (the responder side)."""
    def __init__(self, device, identity, expected_peer, mode="bound"):
        self.identity, self.expected_peer, self.mode = identity, expected_peer, mode
        self.ltks = {}  # connection handle -> LTK, saved when pairing completes
        self.sessions = asyncio.Queue()
        device.on("connection", self._on_connection)
        device.create_l2cap_server(spec=LeCreditBasedChannelSpec(psm=PSM), handler=self._on_channel)

    def _on_connection(self, connection):
        connection.on("pairing", lambda keys: self.ltks.__setitem__(connection.handle, keys.ltk.value))

    def _on_channel(self, channel):
        ltk = self.ltks.get(channel.connection.handle)
        self.sessions.put_nowait(CertAuthSession(self.identity, self.expected_peer, channel, self.mode, ltk))

# --------------------------------------------------------------------------- link helpers
class DelayLink(LocalLink):
    """Delays every data packet, like a relay that extends range."""
    def __init__(self, delay_s):
        super().__init__()
        self.delay_s = delay_s

    def send_acl_data(self, sender_controller, destination_address, transport, data):
        asyncio.get_running_loop().call_later(
            self.delay_s, LocalLink.send_acl_data,
            self, sender_controller, destination_address, transport, data)

async def setup_devices(names, link=None, data_length=None):
    """Power on simulated devices configured for Just Works. data_length sets the LE ACL packet size."""
    link, devices = make_devices(names, link)
    if data_length:
        for controller in link.controllers:
            controller.le_acl_data_packet_length = data_length
    for device in devices.values():
        await device.power_on()
        device.pairing_config_factory = lambda c: PairingConfig(
            sc=True, mitm=False, bonding=True, delegate=PairingDelegate(io_capability=NO_IO))
    return devices

async def connect(central, peripheral):
    got = asyncio.get_running_loop().create_future()
    peripheral.once("connection", got.set_result)
    # Short advertising interval so simulated connections form quickly (not part of any timing).
    await peripheral.start_advertising(auto_restart=False, advertising_interval_min=1.0)
    c_conn = await central.connect(peripheral.random_address)
    p_conn = await asyncio.wait_for(got, TIMEOUT_SECONDS)
    return c_conn, p_conn

async def pair(central, c_conn, p_conn):
    """Just Works pairing. Returns the central's LTK, the peripheral's LTK and the time in ms."""
    loop = asyncio.get_running_loop()
    c_keys, p_keys = loop.create_future(), loop.create_future()
    c_conn.on("pairing", lambda k: c_keys.done() or c_keys.set_result(k))
    p_conn.on("pairing", lambda k: p_keys.done() or p_keys.set_result(k))
    t = time.perf_counter()
    await central.pair(c_conn)
    ck, pk = await asyncio.wait_for(asyncio.gather(c_keys, p_keys), TIMEOUT_SECONDS)
    return ck.ltk.value, pk.ltk.value, (time.perf_counter() - t) * 1e3

async def outcome(session):
    try:
        await asyncio.wait_for(session.result, TIMEOUT_SECONDS)
        return True, "authenticated"
    except AuthError as e:
        return False, str(e)
    except asyncio.TimeoutError:
        return False, "timeout (no result)"

async def authenticate(initiator, connection, identity, expected_peer, ltk, server, mode):
    """Open the certificate channel and run both sides. Time covers channel setup and the exchange."""
    t = time.perf_counter()
    channel = await initiator.create_l2cap_channel(connection, LeCreditBasedChannelSpec(psm=PSM))
    init_session = CertAuthSession(identity, expected_peer, channel, mode, ltk)
    resp_session = await asyncio.wait_for(server.sessions.get(), TIMEOUT_SECONDS)
    init_session.start()
    init_result, resp_result = await asyncio.gather(outcome(init_session), outcome(resp_session))
    return {"initiator": init_result, "responder": resp_result,
            "ms": (time.perf_counter() - t) * 1e3, "sessions": (init_session, resp_session)}

def capture(device, label):
    """Start a pcap of device's HCI traffic in results/<label>.pcap. Returns the open file."""
    f = open(os.path.join(RESULTS, f"{label}.pcap"), "wb")
    device.host.snooper = PcapSnooper(f)
    return f

# --------------------------------------------------------------------------- scenarios
async def direct(label, initiator_id, responder_id, init_peer=BOB, resp_peer=ALICE,
                 mode="bound", pair_first=True, link=None):
    """The initiator authenticates whoever plays the responder (Bob, or Trudy posing as Bob)."""
    d = await setup_devices(["initiator", "responder"], link)
    initiator, responder = d["initiator"], d["responder"]
    with capture(initiator, label):
        server = CertServer(responder, responder_id, resp_peer, mode)
        i_conn, r_conn = await connect(initiator, responder)
        ltk = (await pair(initiator, i_conn, r_conn))[0] if pair_first else None
        return await authenticate(initiator, i_conn, initiator_id, init_peer, ltk, server, mode)

async def relay_mitm(label, ca, alice_id, bob_id, mode):
    """Trudy sits between Alice and Bob, pairs with each, and forwards certificate messages unchanged."""
    d = await setup_devices(["alice", "bob", "trudy"])
    alice, bob, trudy = d["alice"], d["bob"], d["trudy"]
    spec = LeCreditBasedChannelSpec(psm=PSM)
    with capture(alice, label):
        bob_server = CertServer(bob, bob_id, ALICE, mode)
        t_conn, b_conn = await connect(trudy, bob)              # Trudy <-> Bob: LTK2
        await pair(trudy, t_conn, b_conn)
        to_bob = await trudy.create_l2cap_channel(t_conn, spec)
        bob_session = await asyncio.wait_for(bob_server.sessions.get(), TIMEOUT_SECONDS)

        from_alice = asyncio.get_running_loop().create_future()
        trudy.create_l2cap_server(spec=spec, handler=from_alice.set_result)
        a_conn, ta_conn = await connect(alice, trudy)           # Alice <-> Trudy: LTK1
        a_ltk = (await pair(alice, a_conn, ta_conn))[0]

        t = time.perf_counter()
        alice_channel = await alice.create_l2cap_channel(a_conn, spec)
        to_alice = await asyncio.wait_for(from_alice, TIMEOUT_SECONDS)
        to_alice.sink = lambda sdu: to_bob.write(bytes(sdu))
        to_bob.sink = lambda sdu: to_alice.write(bytes(sdu))
        alice_session = CertAuthSession(alice_id, BOB, alice_channel, mode, a_ltk)
        alice_session.start()
        alice_result, bob_result = await asyncio.gather(outcome(alice_session), outcome(bob_session))
        return {"initiator": alice_result, "responder": bob_result, "ms": (time.perf_counter() - t) * 1e3}

async def jw_mitm_no_certs(label):
    """No certificate layer: Trudy completes Just Works pairing with both Alice and Bob."""
    d = await setup_devices(["alice", "bob", "trudy"])
    alice, bob, trudy = d["alice"], d["bob"], d["trudy"]
    with capture(alice, label):
        t_conn, b_conn = await connect(trudy, bob)
        await pair(trudy, t_conn, b_conn)
        a_conn, ta_conn = await connect(alice, trudy)
        await pair(alice, a_conn, ta_conn)
    detail = f"paired with Trudy over Just Works (encrypted={a_conn.is_encrypted}); nothing detects her"
    return {"initiator": (True, detail), "responder": (True, detail), "ms": None}

async def downgrade(label, ca, alice_id, policy):
    """Trudy poses as Bob but offers no certificate service, as if Bob were an older device."""
    d = await setup_devices(["alice", "trudy"])
    alice, trudy = d["alice"], d["trudy"]
    with capture(alice, label):
        a_conn, t_conn = await connect(alice, trudy)
        await pair(alice, a_conn, t_conn)
        try:
            await asyncio.wait_for(
                alice.create_l2cap_channel(a_conn, LeCreditBasedChannelSpec(psm=PSM)), TIMEOUT_SECONDS)
            result = (False, "unexpected: Trudy accepted the certificate channel")
        except Exception as e:
            if policy == "permissive":
                result = (True, f"fell back to plain Just Works ({type(e).__name__}: no certificate service)")
            else:
                result = (False, f"rejected: peer offers no certificate service, strict policy ({type(e).__name__})")
    return {"initiator": result, "responder": (None, "-"), "ms": None}

class ReplayingDevice(Device):
    """Trudy: presents Bob's real certificate and answers every challenge with a signature Bob made earlier."""
    def __init__(self, victim, recorded_signature):
        self.name = f"Trudy replaying {victim.name}"
        self.private_key = None
        self.certificate = victim.certificate
        self.trusted_ca = victim.trusted_ca
        self.revoked_serials = set()
        self.recorded_signature = recorded_signature

    def sign(self, data):
        return self.recorded_signature

async def replay(label, alice_id, bob_id, mode):
    """Record Bob's response from an earlier legitimate session, then replay it to Alice."""
    earlier = await direct(f"{label}_earlier_session", alice_id, bob_id, mode=mode)
    bob_session = earlier["sessions"][1]
    recorded = next(payload for msg_type, payload in bob_session.sent if msg_type == MSG_RESPONSE)
    return await direct(label, alice_id, ReplayingDevice(bob_id, recorded), mode=mode)

async def challenge_before_certificate(label, bob_id):
    """Trudy sends Bob a challenge without ever sending a certificate. Does Bob sign it?"""
    d = await setup_devices(["trudy", "bob"])
    trudy, bob = d["trudy"], d["bob"]
    with capture(bob, label):
        server = CertServer(bob, bob_id, ALICE, "bound")
        t_conn, b_conn = await connect(trudy, bob)
        await pair(trudy, t_conn, b_conn)
        channel = await trudy.create_l2cap_channel(t_conn, LeCreditBasedChannelSpec(psm=PSM))
        bob_session = await asyncio.wait_for(server.sessions.get(), TIMEOUT_SECONDS)
        reply = asyncio.get_running_loop().create_future()
        channel.sink = lambda sdu: reply.done() or reply.set_result(bytes(sdu))
        channel.write(bytes([MSG_CHALLENGE]) + os.urandom(32))
        answer = await asyncio.wait_for(reply, TIMEOUT_SECONDS)
        await outcome(bob_session)   # collect Bob's own verdict
    if answer[0] == MSG_RESPONSE:
        result = (True, f"Bob signed a challenge from a peer with no certificate ({len(answer) - 1}-byte signature)")
    else:
        result = (False, f"Bob refused: {answer[1:].decode(errors='replace')}")
    return {"initiator": (None, "-"), "responder": result, "ms": None}

# --------------------------------------------------------------------------- runner
def build_scenarios():
    ca = CertificateAuthority()
    rogue_ca = CertificateAuthority(name="BLE Test Root CA") # same name, different key
    alice = Device(ALICE, ca)
    bob = Device(BOB, ca)

    trudy_own_cert = Device("Trudy's MITM", ca)
    cloned = Device("Trudy's device", ca)
    cloned.certificate = bob.certificate                     # Bob's certificate, Trudy's key
    stolen = Device(BOB, ca)
    stolen.private_key, stolen.certificate = bob.private_key, bob.certificate
    expired = Device(BOB, ca)
    expired.certificate = ca.issue_certificate(
        BOB, expired.private_key.public_key(),
        not_before=datetime.now(timezone.utc) - timedelta(days=60), days=30)
    revoked_bob = Device(BOB, ca)
    alice_with_crl = Device(ALICE, ca, revoked_serials={revoked_bob.certificate.serial_number})

    both, init, resp = ("initiator", "responder"), ("initiator",), ("responder",)
    # id, scenario, kind, mode, honest side(s), expected (did the honest side accept?), labels, coroutine
    return [
        ("L0", "Certificates without pairing", "legit", "unbound", both, "accepted",
         (ALICE, BOB), lambda: direct("L0", alice, bob, mode="unbound", pair_first=False)),
        ("L1", "Certificates after Just Works pairing", "legit", "bound", both, "accepted",
         (ALICE, BOB), lambda: direct("L1", alice, bob, mode="bound")),
        ("L2", "Certificates after Just Works pairing", "legit", "unbound", both, "accepted",
         (ALICE, BOB), lambda: direct("L2", alice, bob, mode="unbound")),
        ("A0", "Just Works MITM, no certificate layer", "attack", "none", both, "accepted",
         (ALICE, BOB), lambda: jw_mitm_no_certs("A0")),
        ("A1", "Relay MITM", "attack", "unbound", both, "accepted",
         (ALICE, BOB), lambda: relay_mitm("A1", ca, alice, bob, "unbound")),
        ("A2", "Relay MITM", "attack", "bound", both, "rejected",
         (ALICE, BOB), lambda: relay_mitm("A2", ca, alice, bob, "bound")),
        ("A3a", "Impersonation with own valid certificate (to Alice)", "attack", "bound", init, "rejected",
         (ALICE, "Trudy as Bob"), lambda: direct("A3a", alice, trudy_own_cert)),
        ("A3b", "Impersonation with own valid certificate (to Bob)", "attack", "bound", resp, "rejected",
         ("Trudy as Alice", BOB), lambda: direct("A3b", trudy_own_cert, bob)),
        ("A4", "Rogue CA with the same name", "attack", "bound", init, "rejected",
         (ALICE, "Trudy as Bob"), lambda: direct("A4", alice, Device(BOB, rogue_ca))),
        ("A5", "Cloned certificate without the private key", "attack", "bound", init, "rejected",
         (ALICE, "Trudy as Bob"), lambda: direct("A5", alice, cloned)),
        ("A6", "Expired certificate", "attack", "bound", init, "rejected",
         (ALICE, "Bob (expired)"), lambda: direct("A6", alice, expired)),
        ("A7", "Revoked certificate", "attack", "bound", init, "rejected",
         (ALICE, "Bob (revoked)"), lambda: direct("A7", alice_with_crl, revoked_bob)),
        ("A8", "Stolen private key", "attack", "bound", init, "accepted",
         (ALICE, "Trudy as Bob"), lambda: direct("A8", alice, stolen)),
        ("A9", "Downgrade to plain Just Works, permissive policy", "attack", "bound", init, "accepted",
         (ALICE, "Trudy as Bob"), lambda: downgrade("A9", ca, alice, "permissive")),
        ("A10", "Downgrade to plain Just Works, strict policy", "attack", "bound", init, "rejected",
         (ALICE, "Trudy as Bob"), lambda: downgrade("A10", ca, alice, "strict")),
        ("A11", "Replayed signature from an earlier session", "attack", "bound", init, "rejected",
         (ALICE, "Trudy as Bob"), lambda: replay("A11", alice, bob, "bound")),
        ("A12", "Relay that extends range (20 ms per packet)", "attack", "bound", both, "accepted",
         (ALICE, BOB), lambda: direct("A12", alice, bob, mode="bound", link=DelayLink(0.020))),
        ("A13", "Challenge before certificate (signing oracle)", "attack", "bound", resp, "rejected",
         ("Trudy", BOB), lambda: challenge_before_certificate("A13", bob)),
    ]

def describe(kind, observed):
    if kind == "legit":
        return "authenticated" if observed == "accepted" else "failed"
    return "attack succeeds" if observed == "accepted" else "attack blocked"

async def main():
    os.makedirs(RESULTS, exist_ok=True)
    # Bumble logs a traceback when the downgrade scenarios' channel request is refused; that is expected.
    logging.getLogger("bumble.l2cap").setLevel(logging.CRITICAL)

    # Test and time regular Just Works pairing
    elapsed = await pair_devices.main(False)
    print(f"Normal Just Works pairing takes {elapsed:.1f} ms.\n")

    rows = []
    for test_id, name, kind, mode, honest, expected, (init_label, resp_label), run in build_scenarios():
        r = await run()
        observed = "accepted" if all(r[side][0] for side in honest) else "rejected"
        verdict = "PASS" if observed == expected else "FAIL"
        ms = f"{r['ms']:.0f} ms" if r["ms"] is not None else "-"
        print(f"** {test_id} {name} [{mode}]: {describe(kind, observed)} [{verdict}] ({ms}) **")
        print(f"   {init_label}: {r['initiator'][1]}")
        print(f"   {resp_label}: {r['responder'][1]}")
        rows.append({
            "test_id": test_id, "scenario": name, "kind": kind, "mode": mode,
            "expected": describe(kind, expected), "observed": describe(kind, observed), "verdict": verdict,
            "initiator": init_label, "initiator_result": r["initiator"][1],
            "responder": resp_label, "responder_result": r["responder"][1],
            "auth_ms": f"{r['ms']:.1f}" if r["ms"] is not None else "",
        })

    path = os.path.join(RESULTS, "results.csv")
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    passed = sum(row["verdict"] == "PASS" for row in rows)
    print(f"\n{passed}/{len(rows)} scenarios behaved as expected. Results written to {path}")
    sys.exit(0 if passed == len(rows) else 1)

if __name__ == "__main__":
    asyncio.run(main())
