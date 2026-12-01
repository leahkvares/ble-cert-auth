"""
Measure what certificate authentication costs on top of Just Works pairing.

    python measure_cert_auth.py             # 10 runs per configuration -> results/measurements.csv
    python measure_cert_auth.py --runs 30

Configurations: signature algorithm (RSA-2048, ECDSA P-256) x mode (unbound, bound)
x LE ACL data length (27 B default, 251 B with Data Length Extension).

For each configuration it records the median Just Works pairing time, the median
certificate-authentication time (channel setup + exchange), the bytes of certificate
messages sent, and the link-layer packets needed for pairing and for certificate
authentication.

Packets are counted as the ACL fragments both hosts send to their controllers. Each
fragment fits in one link-layer data packet at the given data length. (Bumble's
simulated controller hands received data to the host in one piece, so received
packets would undercount.) Timings come from this computer's CPU: compare them with
each other rather than reading them as embedded-device numbers.
"""
import argparse
import asyncio
import csv
import os
import statistics
import struct

from bumble.snoop import PcapSnooper

from cert_test import (
    ALICE, BOB, RESULTS,
    CertificateAuthority, CertServer, Device,
    authenticate, connect, pair, setup_devices,
)

ALGORITHMS = {"rsa": "RSA-2048", "ecdsa": "ECDSA P-256"}
MODES = ("unbound", "bound")
DATA_LENGTHS = (27, 251)
PCAP_DIR = os.path.join(RESULTS, "measurement_pcaps")


def count_sent_acl(pcap_path):
    """Count the ACL data packets (and payload bytes) a host sent, from a Bumble PcapSnooper capture."""
    data, offset, packets, payload = open(pcap_path, "rb").read(), 24, 0, 0
    while offset < len(data):
        incl = struct.unpack("<I", data[offset + 8:offset + 12])[0]
        record = data[offset + 16:offset + 16 + incl]
        offset += 16 + incl
        direction, pkt = struct.unpack(">I", record[:4])[0], record[4:]
        if direction == 0 and pkt and pkt[0] == 0x02:           # sent by the host; H4 0x02 = ACL data
            packets += 1
            payload += struct.unpack("<H", pkt[3:5])[0]
    return packets, payload


async def captured(devices, tag, phase, coroutine):
    """Run coroutine while capturing every device's HCI traffic; return its result and (packets, bytes) sent."""
    paths = {name: os.path.join(PCAP_DIR, f"{tag}_{phase}_{name}.pcap") for name in devices}
    files = {name: open(path, "wb") for name, path in paths.items()}
    for name, device in devices.items():
        device.host.snooper = PcapSnooper(files[name])
    try:
        result = await coroutine
    finally:
        for name, device in devices.items():
            device.host.snooper = None
            files[name].close()
    counts = [count_sent_acl(path) for path in paths.values()]
    return result, (sum(c[0] for c in counts), sum(c[1] for c in counts))


async def one_run(alice_id, bob_id, mode, data_length, tag):
    d = await setup_devices(["alice", "bob"], data_length=data_length)
    alice, bob = d["alice"], d["bob"]
    server = CertServer(bob, bob_id, ALICE, mode)
    a_conn, b_conn = await connect(alice, bob)

    (ltk, _, pairing_ms), pairing_counts = await captured(
        d, tag, "pairing", pair(alice, a_conn, b_conn))
    r, auth_counts = await captured(
        d, tag, "cert_auth", authenticate(alice, a_conn, alice_id, BOB, ltk, server, mode))

    if not (r["initiator"][0] and r["responder"][0]):
        raise RuntimeError(f"{tag}: authentication failed: {r['initiator'][1]} / {r['responder'][1]}")
    init_session, resp_session = r["sessions"]
    return {
        "pairing_ms": pairing_ms,
        "pairing_packets": pairing_counts[0],
        "auth_ms": r["ms"],
        "auth_packets": auth_counts,
        "sdu_bytes": init_session.bytes_sent + resp_session.bytes_sent,
    }


async def main(runs):
    os.makedirs(PCAP_DIR, exist_ok=True)
    rows = []
    for algorithm, label in ALGORITHMS.items():
        ca = CertificateAuthority(algorithm=algorithm)
        alice_id, bob_id = Device(ALICE, ca), Device(BOB, ca)
        for mode in MODES:
            for data_length in DATA_LENGTHS:
                tag = f"{algorithm}_{mode}_{data_length}"
                samples = [await one_run(alice_id, bob_id, mode, data_length, tag) for _ in range(runs)]
                row = {
                    "algorithm": label,
                    "mode": mode,
                    "le_data_length_bytes": data_length,
                    "runs": runs,
                    "pairing_ms_median": f"{statistics.median(s['pairing_ms'] for s in samples):.2f}",
                    "pairing_ll_packets": int(statistics.median(s["pairing_packets"] for s in samples)),
                    "cert_auth_ms_median": f"{statistics.median(s['auth_ms'] for s in samples):.2f}",
                    "cert_auth_ll_packets": int(statistics.median(s["auth_packets"][0] for s in samples)),
                    "cert_auth_ll_payload_bytes": int(statistics.median(s["auth_packets"][1] for s in samples)),
                    "cert_message_bytes": int(statistics.median(s["sdu_bytes"] for s in samples)),
                    "certificate_bytes": len(alice_id.cert_der),
                    "signature_bytes": len(alice_id.sign(b"size check")),
                }
                rows.append(row)
                print(f"{label:<12} {mode:<8} DL {data_length:>3} B: pairing {row['pairing_ms_median']} ms, "
                      f"cert auth {row['cert_auth_ms_median']} ms, {row['cert_auth_ll_packets']} packets "
                      f"(pairing {row['pairing_ll_packets']}), "
                      f"{row['cert_message_bytes']} B of certificate messages")

    path = os.path.join(RESULTS, "measurements.csv")
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {path} (captures of each configuration's last run are in {PCAP_DIR}/)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=10, help="runs per configuration (median reported)")
    asyncio.run(main(parser.parse_args().runs))
