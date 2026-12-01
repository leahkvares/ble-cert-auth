"""Run every legitimate, attack and measurement scenario against the certificate layer.

    python run_test_scenarios.py              # run all tests once, write results/results.csv
    python run_test_scenarios.py --repeat 10  # repeat the timed tests (L1, E1) and report medians

Captures (.pcap) for each scenario are written to results/ for Wireshark
(filter `btsmp` for pairing, `btatt` for the certificate exchange).
"""
import argparse
import asyncio
import csv
import os
import statistics
import struct
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from bumble.device import Peer
from bumble.gatt import Characteristic, CharacteristicValue, Service
from bumble.link import LocalLink
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper

from certificate_authority import AuthError, CertificateAuthority
from cert_auth_protocol import (CERT_UUID, CHALLENGE_UUID, PROOF_UUID, RESPONSE_UUID, SERVICE_UUID,
                      STATUS_UUID, CertIdentity, CertResponder, authenticate, track_ltk)
from build_devices import make_devices

RESULTS = "results"
NO_IO = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT
ALICE, BOB, TRUDY = "Alice's phone", "Bob's watch", "Trudy's fake peripheral"


# ----------------------------------------------------------------------------- helpers
def just_works(device):
    device.pairing_config_factory = lambda c: PairingConfig(
        sc=True, mitm=False, bonding=True, delegate=PairingDelegate(io_capability=NO_IO))


async def world(names, link=None, capture=None):
    """Power on fresh devices on one link. capture='x.pcap' snoops the first device."""
    link, devices = make_devices(names, link)
    first = devices[names[0]]
    if capture:
        first.host.snooper = PcapSnooper(open(os.path.join(RESULTS, capture), "wb"))
    for dev in devices.values():
        await dev.power_on()
        just_works(dev)
    return devices


async def connect_and_pair(central, peripheral):
    """Connect central -> peripheral and run Just Works pairing. Returns both connections."""
    loop = asyncio.get_running_loop()
    got = loop.create_future()
    peripheral.once("connection", got.set_result)
    await peripheral.start_advertising(auto_restart=False)
    c_conn = await central.connect(peripheral.random_address)
    p_conn = await got
    track_ltk(c_conn)
    track_ltk(p_conn)
    done = loop.create_future()
    p_conn.on("pairing", lambda keys: done.done() or done.set_result(keys))
    await central.pair(c_conn)
    await done
    await asyncio.sleep(0)          # let both sides store their LTK
    return c_conn, p_conn


def new_identity(name, ca, mode="bound", revoked=(), valid_from=None, days=30, key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    cert = ca.issue(name, key.public_key(), valid_from=valid_from, days=days)
    return CertIdentity(name, key, cert, ca.cert, mode=mode, revoked=revoked)


async def cert_chars(peer):
    service = (await peer.discover_service(SERVICE_UUID))[0]
    return {str(c.uuid).upper(): c for c in await peer.discover_characteristics(service=service)}


def count_att(pcap_path):
    """Count ATT packets (L2CAP CID 0x0004) in a Bumble PcapSnooper capture."""
    data, offset, n = open(pcap_path, "rb").read(), 24, 0
    while offset < len(data):
        incl = struct.unpack("<I", data[offset + 8:offset + 12])[0]
        pkt = data[offset + 16:offset + 16 + incl][4:]       # skip 4-byte direction header
        offset += 16 + incl
        if pkt and pkt[0] == 0x02 and struct.unpack("<H", pkt[7:9])[0] == 0x0004:
            n += 1
    return n


# ----------------------------------------------------------------------------- attackers
class ProxyResponder:
    """Trudy's GATT server that forwards every certificate message to Bob (relay MITM)."""

    def __init__(self, trudy, upstream, chars):
        R, W = Characteristic.Properties.READ, Characteristic.Properties.WRITE
        rd, wr = Characteristic.READABLE, Characteristic.WRITEABLE

        def fwd_read(uuid):
            return CharacteristicValue(read=lambda conn: upstream.read_value(chars[uuid]))

        def fwd_write(uuid):
            async def write(conn, value):
                await upstream.write_value(chars[uuid], value, with_response=True)
            return CharacteristicValue(write=write)

        trudy.add_service(Service(SERVICE_UUID, [
            Characteristic(CERT_UUID, R, rd, fwd_read(CERT_UUID)),
            Characteristic(CHALLENGE_UUID, W, wr, fwd_write(CHALLENGE_UUID)),
            Characteristic(RESPONSE_UUID, R, rd, fwd_read(RESPONSE_UUID)),
            Characteristic(PROOF_UUID, W, wr, fwd_write(PROOF_UUID)),
            Characteristic(STATUS_UUID, R, rd, fwd_read(STATUS_UUID)),
        ]))


class ReplayResponder:
    """Trudy serves Bob's real certificate and a response Bob signed for an earlier nonce."""

    def __init__(self, trudy, cert_der, old_response):
        R, W = Characteristic.Properties.READ, Characteristic.Properties.WRITE
        rd, wr = Characteristic.READABLE, Characteristic.WRITEABLE
        trudy.add_service(Service(SERVICE_UUID, [
            Characteristic(CERT_UUID, R, rd, CharacteristicValue(read=lambda c: cert_der)),
            Characteristic(CHALLENGE_UUID, W, wr, CharacteristicValue(write=lambda c, v: None)),
            Characteristic(RESPONSE_UUID, R, rd, CharacteristicValue(read=lambda c: old_response)),
            Characteristic(PROOF_UUID, W, wr, CharacteristicValue(write=lambda c, v: None)),
            Characteristic(STATUS_UUID, R, rd, CharacteristicValue(read=lambda c: b"\x01")),
        ]))


class DelayLink(LocalLink):
    """Delays every data packet, like a relay that extends range."""

    def __init__(self, delay_s):
        super().__init__()
        self.delay_s = delay_s

    def send_acl_data(self, sender_controller, destination_address, transport, data):
        asyncio.get_running_loop().call_later(
            self.delay_s, LocalLink.send_acl_data,
            self, sender_controller, destination_address, transport, data)


# ----------------------------------------------------------------------------- scenarios
async def direct(responder_id, alice_mode="bound", alice_revoked=(), policy="strict",
                 with_service=True, link=None, mtu=None, capture=None):
    """Alice authenticates whoever plays the responder role (Bob, or Trudy posing as Bob)."""
    trusted_ca = responder_id["ca"]                          # the CA Alice trusts
    d = await world(["alice", "responder"], link, capture)
    alice, responder = d["alice"], d["responder"]
    alice_id = new_identity(ALICE, trusted_ca, alice_mode, revoked=alice_revoked)
    if with_service:
        CertResponder(responder, responder_id["id"], expected_initiator=ALICE)
    a_conn, _ = await connect_and_pair(alice, responder)
    if mtu:
        await Peer(a_conn).request_mtu(mtu)
    return await authenticate(a_conn, alice_id, BOB, policy=policy)


async def jw_mitm_no_certs():
    """A0: Trudy pairs with both sides and rewrites Bob's data; Alice cannot tell."""
    svc, hr = "6E4C0100-8D1A-4B7E-9C3F-2A5B7D9E1F00", "6E4C0101-8D1A-4B7E-9C3F-2A5B7D9E1F00"
    d = await world(["alice", "bob", "trudy"], capture="A0.pcap")
    alice, bob, trudy = d["alice"], d["bob"], d["trudy"]
    rd = Characteristic.READABLE | Characteristic.READ_REQUIRES_ENCRYPTION
    bob.add_service(Service(svc, [Characteristic(hr, Characteristic.Properties.READ, rd,
                                                 b"heart rate: 72 bpm")]))
    t_bob, _ = await connect_and_pair(trudy, bob)
    up = Peer(t_bob)
    s = (await up.discover_service(svc))[0]
    real = bytes(await up.read_value((await up.discover_characteristics(service=s))[0]))
    trudy.add_service(Service(svc, [Characteristic(hr, Characteristic.Properties.READ,
                                                   Characteristic.READABLE, b"heart rate: 180 bpm")]))
    a_conn, _ = await connect_and_pair(alice, trudy)
    ap = Peer(a_conn)
    s2 = (await ap.discover_service(svc))[0]
    got = bytes(await ap.read_value((await ap.discover_characteristics(service=s2))[0]))
    return {"authenticated": True, "result": f"Alice read {got.decode()!r} over an encrypted link "
                                             f"(encrypted={a_conn.is_encrypted}); Bob sent {real.decode()!r}"}


async def relay_mitm(mode):
    """A1/A2: Trudy relays the certificate exchange between Alice and the real Bob."""
    ca = CertificateAuthority()
    d = await world(["alice", "bob", "trudy"], capture=f"relay_{mode}.pcap")
    alice, bob, trudy = d["alice"], d["bob"], d["trudy"]
    alice_id, bob_id = new_identity(ALICE, ca, mode), new_identity(BOB, ca, mode)
    CertResponder(bob, bob_id, expected_initiator=ALICE)
    t_bob, _ = await connect_and_pair(trudy, bob)          # Trudy <-> Bob, LTK2
    upstream = Peer(t_bob)
    ProxyResponder(trudy, upstream, await cert_chars(upstream))
    a_conn, _ = await connect_and_pair(alice, trudy)        # Alice <-> Trudy, LTK1
    return await authenticate(a_conn, alice_id, BOB)


async def replay():
    """A11: Trudy collects a response from Bob for her own nonce, then replays it to Alice."""
    ca = CertificateAuthority()
    d = await world(["alice", "bob", "trudy"], capture="A11.pcap")
    alice, bob, trudy = d["alice"], d["bob"], d["trudy"]
    alice_id, bob_id = new_identity(ALICE, ca), new_identity(BOB, ca)
    CertResponder(bob, bob_id, expected_initiator=ALICE)
    t_bob, _ = await connect_and_pair(trudy, bob)
    up = Peer(t_bob)
    chars = await cert_chars(up)
    await up.write_value(chars[CHALLENGE_UUID], os.urandom(16), with_response=True)
    old = bytes(await up.read_value(chars[RESPONSE_UUID]))
    ReplayResponder(trudy, bob_id.cert.public_bytes(serialization.Encoding.DER), old)
    a_conn, _ = await connect_and_pair(alice, trudy)
    return await authenticate(a_conn, alice_id, BOB)


def build_tests():
    ca = CertificateAuthority()
    real_bob = new_identity(BOB, ca)

    def bob(**kw):
        return {"ca": ca, "id": new_identity(BOB, ca, **kw)}

    def as_responder(identity):
        return {"ca": ca, "id": identity}

    revoked = bob()
    expired = bob(valid_from=datetime.now(timezone.utc) - timedelta(days=60), days=30)
    rogue_ca = CertificateAuthority()                       # same default name, different key
    cloned = CertIdentity(BOB, ec.generate_private_key(ec.SECP256R1()), real_bob.cert, ca.cert)
    stolen = CertIdentity(BOB, real_bob.key, real_bob.cert, ca.cert)

    # (id, scenario, mode, policy, expected, coroutine)
    return [
        ("L1", "Legitimate, bound", "bound", "strict", "accepted", lambda: direct(bob(), capture="L1.pcap")),
        ("L2", "Legitimate, unbound", "unbound", "strict", "accepted",
         lambda: direct(bob(mode="unbound"), alice_mode="unbound", capture="L2.pcap")),
        ("A0", "Just Works MITM, no certificates", "none", "-", "accepted", jw_mitm_no_certs),
        ("A1", "Relay MITM, unbound", "unbound", "strict", "accepted", lambda: relay_mitm("unbound")),
        ("A2", "Relay MITM, bound", "bound", "strict", "rejected", lambda: relay_mitm("bound")),
        ("A3", "Impersonation with own valid certificate", "bound", "strict", "rejected",
         lambda: direct(as_responder(new_identity(TRUDY, ca)), capture="A3.pcap")),
        ("A4", "Rogue CA with the same name", "bound", "strict", "rejected",
         lambda: direct(as_responder(new_identity(BOB, rogue_ca)), capture="A4.pcap")),
        ("A5", "Cloned certificate, no private key", "bound", "strict", "rejected",
         lambda: direct(as_responder(cloned), capture="A5.pcap")),
        ("A6", "Expired certificate", "bound", "strict", "rejected", lambda: direct(expired, capture="A6.pcap")),
        ("A7", "Revoked certificate", "bound", "strict", "rejected",
         lambda: direct(revoked, alice_revoked={revoked["id"].cert.serial_number}, capture="A7.pcap")),
        ("A8", "Stolen private key", "bound", "strict", "accepted",
         lambda: direct(as_responder(stolen), capture="A8.pcap")),
        ("A9", "Downgrade, permissive policy", "bound", "permissive", "accepted",
         lambda: direct(bob(), policy="permissive", with_service=False, capture="A9.pcap")),
        ("A10", "Downgrade, strict policy", "bound", "strict", "rejected",
         lambda: direct(bob(), policy="strict", with_service=False, capture="A10.pcap")),
        ("A11", "Replayed signature", "bound", "strict", "rejected", replay),
        ("A12", "Relay that extends range (20 ms per packet)", "bound", "strict", "accepted",
         lambda: direct(bob(), link=DelayLink(0.020))),
    ]


# ----------------------------------------------------------------------------- runner
async def run_test(test):
    test_id, name, mode, policy, expected, factory = test
    try:
        r = await factory()
        accepted = bool(r.get("authenticated") or r.get("fallback"))
        reason, ms = r["result"], r.get("ms")
    except AuthError as e:
        accepted, reason, ms = False, str(e), None
    observed = "accepted" if accepted else "rejected"
    flag = "ok" if observed == expected else "UNEXPECTED"
    print(f"{test_id:<4} {name:<44} expected {expected:<9} observed {observed:<9} [{flag}] {reason}")
    return {"test_id": test_id, "scenario": name, "mode": mode, "policy": policy, "expected": expected,
            "observed": observed, "reason": reason, "auth_ms": f"{ms:.1f}" if ms else "",
            "att_packets": ""}


async def main(repeat):
    os.makedirs(RESULTS, exist_ok=True)
    rows = []
    print("--- scenarios ---")
    for test in build_tests():
        rows.append(await run_test(test))

    print(f"--- measurements (median of {repeat} run(s)) ---")
    ca = CertificateAuthority()
    for mtu in (23, 247):
        times, packets = [], None
        for i in range(repeat):
            cap = f"E1_mtu{mtu}.pcap"
            r = await direct({"ca": ca, "id": new_identity(BOB, ca)},
                             mtu=None if mtu == 23 else mtu, capture=cap)
            times.append(r["ms"])
            packets = count_att(os.path.join(RESULTS, cap))
        med = statistics.median(times)
        print(f"E1   MTU {mtu:<3}: authentication {med:.1f} ms, {packets} ATT packets "
              f"(includes service discovery), certificate {r['cert_bytes']} B")
        rows.append({"test_id": f"E1-mtu{mtu}", "scenario": f"Packet count at MTU {mtu}", "mode": "bound",
                     "policy": "strict", "expected": "", "observed": "accepted", "reason": "",
                     "auth_ms": f"{med:.1f}", "att_packets": packets})

    path = os.path.join(RESULTS, "results.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=1, help="repeat timed measurements N times")
    asyncio.run(main(ap.parse_args().repeat))
