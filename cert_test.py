"""
Test simulated cert based authentication and log to PCAP. 
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from bumble.l2cap import LeCreditBasedChannelSpec
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper
from bumble.testing.test_utils import TwoDevices

import pair_devices

PSM = 0x00F1 # indicate a custom service is communicating
MSG_CERT, MSG_CHALLENGE, MSG_RESPONSE = 1, 2, 3 # Cert, random challenge, and then signature
TIMEOUT_SECONDS = 5.0

class AuthError(Exception):
    pass

class CertificateAuthority:
    def __init__(self, name="BLE Test Root CA"):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048) 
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

    def issue_certificate(self, device_name, public_key):
        now = datetime.now(timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_name)]))
            .issuer_name(self.certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=30))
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
    def __init__(self, name, ca):
        self.name = name
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.certificate = ca.issue_certificate(name, self.private_key.public_key())
        self.trusted_ca = ca.certificate 

    @property
    def cert_der(self):
        return self.certificate.public_bytes(serialization.Encoding.DER)

    def sign(self, data):
        return self.private_key.sign(
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

    def verify_peer_certificate(self, der, expected_name):
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError as e:
            raise AuthError(f"Malformed certificate: {e}")

        # Check CA name and correct signature
        try:
            cert.verify_directly_issued_by(self.trusted_ca)
        except InvalidSignature:
            raise AuthError("Certificate signature does not verify under a trusted CA")

        # Check still valid
        now = datetime.now(timezone.utc)
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise AuthError("Certificate expired or not yet valid")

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

class CertAuthSession:
    def __init__(self, identity, expected_peer, channel):
        self.identity = identity
        self.expected_peer = expected_peer
        self.channel = channel
        self.peer_cert = None
        self.my_challenge = None
        self.sent_cert = False
        self.result = asyncio.get_running_loop().create_future()
        channel.sink = self._on_sdu

    def _send(self, msg_type, payload=b""):
        self.channel.write(bytes([msg_type]) + payload)

    def _send_cert(self):
        if not self.sent_cert:
            self.sent_cert = True
            self._send(MSG_CERT, self.identity.cert_der)

    def start(self):
        self._send_cert()

    def _on_sdu(self, sdu):
        try:
            self._handle(sdu[0], bytes(sdu[1:]))
        except Exception as e:
            if not self.result.done():
                self.result.set_exception(e)

    def _handle(self, msg_type, payload):
        if msg_type == MSG_CERT:
            self._send_cert()
            self.peer_cert = self.identity.verify_peer_certificate(payload, self.expected_peer)
            self.my_challenge = os.urandom(32)
            self._send(MSG_CHALLENGE, self.my_challenge)

        elif msg_type == MSG_CHALLENGE:
            self._send(MSG_RESPONSE, self.identity.sign(payload))

        elif msg_type == MSG_RESPONSE:
            if self.peer_cert is None or self.my_challenge is None:
                raise AuthError("Response received before certificate was verified")
            try:
                self.peer_cert.public_key().verify(
                    payload, self.my_challenge, padding.PKCS1v15(), hashes.SHA256()
                )
            except InvalidSignature:
                raise AuthError("Challenge-response failed (peer lacks the private key)")
            if not self.result.done():
                self.result.set_result(self.expected_peer)
        else:
            raise AuthError(f"Unknown message type {msg_type}")

async def run_scenario(label, initiator, responder, init_expects, resp_expects, init_peer, resp_peer, pair_first=True):
    d = TwoDevices()
    with open(f"results/{label}.pcap", "wb") as f:
        d.devices[0].host.snooper = PcapSnooper(f)
        t = time.perf_counter()
        await d.setup_connection()

        if pair_first: # pair with Just Works first
            for i in (0, 1):
                d.connections[i].on('pairing', lambda keys, i=i: d.on_paired(i, keys))
                d.devices[i].pairing_config_factory = lambda c: PairingConfig(
                    sc=True, mitm=False, bonding=True,
                    delegate=PairingDelegate(
                        io_capability=PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT))
            await d.devices[0].pair(d.connections[0])
            await d.paired[0]

        spec = LeCreditBasedChannelSpec(psm=PSM)
        resp_session = asyncio.get_running_loop().create_future()

        def on_channel(channel):
            resp_session.set_result(CertAuthSession(responder, resp_peer, channel))

        d.devices[1].create_l2cap_server(spec=spec, handler=on_channel)

        channel = await d.devices[0].create_l2cap_channel(d.connections[0], spec)
        init_session = CertAuthSession(initiator, init_peer, channel)
        resp_session= await asyncio.wait_for(resp_session, TIMEOUT_SECONDS)
        init_session.start()

        async def outcome(session):
            try:
                await asyncio.wait_for(session.result, TIMEOUT_SECONDS)
                return True, "authenticated"
            except AuthError as e:
                return False, str(e)
            except asyncio.TimeoutError:
                return False, "timeout (no result) aaaagh"

        (initiator_ok, initiator_msg), (responder_ok, responder_msg) = await asyncio.gather(
            outcome(init_session), outcome(resp_session))
        ms = (time.perf_counter() - t) * 1e3

    def check(expect, ok):
        return "    " if expect is None else ("PASS" if expect == ok else "FAIL")

    check_initiator, check_responder = check(init_expects, initiator_ok), check(resp_expects, responder_ok)
    print(f"** {label} (encrypted={d.connections[0].is_encrypted}, {ms:.0f} ms) **")
    print(f"  [{check_initiator}] {initiator.name} -> {init_peer}: {initiator_msg}")
    print(f"  [{check_responder}] {responder.name} -> {resp_peer}: {responder_msg}")
    return "FAIL" not in (check_initiator, check_responder)


async def main():
    ca = CertificateAuthority()
    rogue_ca = CertificateAuthority(name="BLE Test Root CA")

    ALICE, BOB = "Alice's phone", "Bob's watch"
    alice = Device(ALICE, ca)
    bob = Device(BOB, ca)
    results = []

    # Test and time regular Just Works pairing
    elapsed = await pair_devices.main(False)
    print(f"Normal Just Works pairing takes {elapsed} ms.")

    # Test legit mutual authentication w/ certs
    results.append(await run_scenario(
        "cert_mutual_ok", alice, bob, True, True, BOB, ALICE, pair_first=False))

    # Test mutal auth after SMP Secure Connections pairing 
    results.append(await run_scenario(
        "cert_mutual_ok_after_pairing", alice, bob, True, True, BOB, ALICE))

    # Test cert signed by untrusted CA
    trudy_rogue = Device(BOB, rogue_ca)
    results.append(await run_scenario(
        "cert_rogue_ca", alice, trudy_rogue, False, None, BOB, ALICE))

    # Test MITM Alice and Trudy
    trudy_wrong_id = Device("Trudy's MITM", ca)
    results.append(await run_scenario(
        "cert_wrong_identity_to_alice", alice, trudy_wrong_id, False, None, BOB, ALICE))

    # Test MITM Trudy and Bob
    trudy_central = Device("Trudy's MITM", ca)
    results.append(await run_scenario(
        "cert_wrong_identity_to_bob", trudy_central, bob, None, False, BOB, ALICE))

    # Test replay attack
    trudy_replay = Device("Trudy's device", ca)
    trudy_replay.certificate = bob.certificate
    results.append(await run_scenario(
        "cert_replay", alice, trudy_replay, False, None, BOB, ALICE))

    print(f"{sum(results)}/{len(results)} tests passed")
    sys.exit(0 if all(results) else 1)

if __name__ == "__main__":
    asyncio.run(main())