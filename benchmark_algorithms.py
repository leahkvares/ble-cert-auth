"""E2: certificate size, signature size, link-layer packets and sign/verify time per algorithm.

    python benchmark_algorithms.py     # prints a table and writes results/bench.csv

Link-layer packets = certificate size / LE data length (27 B default, 251 B with Data Length
Extension), rounded up, ignoring L2CAP headers. Timings are from this machine's CPU,
so compare algorithms with each other rather than reading them as embedded-device numbers.
"""
import csv
import math
import os
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.x509.oid import NameOID

MSG = os.urandom(64)
RUNS = 300


def device_cert(key, hash_alg):
    """A device certificate like the ones cert_test.py issues, signed with the given key."""
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bob's watch")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BLE Test Root CA")]))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                           critical=True)
            .sign(key, hash_alg))


ALGORITHMS = {
    "ECDSA P-256": (lambda: ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(),
                    lambda k: k.sign(MSG, ec.ECDSA(hashes.SHA256())),
                    lambda k, s: k.public_key().verify(s, MSG, ec.ECDSA(hashes.SHA256()))),
    "Ed25519": (ed25519.Ed25519PrivateKey.generate, None,
                lambda k: k.sign(MSG), lambda k, s: k.public_key().verify(s, MSG)),
    "RSA-2048": (lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256(),
                 lambda k: k.sign(MSG, padding.PKCS1v15(), hashes.SHA256()),
                 lambda k, s: k.public_key().verify(s, MSG, padding.PKCS1v15(), hashes.SHA256())),
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey.generate, None,          # post-quantum (FIPS 204)
                  lambda k: k.sign(MSG), lambda k, s: k.public_key().verify(s, MSG)),
}


def avg_ms(fn):
    start = time.perf_counter()
    for _ in range(RUNS):
        fn()
    return (time.perf_counter() - start) / RUNS * 1e3


def main():
    rows = []
    for name, (keygen, hash_alg, sign, verify) in ALGORITHMS.items():
        key = keygen()
        cert = len(device_cert(key, hash_alg).public_bytes(serialization.Encoding.DER))
        sig = sign(key)
        rows.append({"algorithm": name, "cert_bytes": cert, "sig_bytes": len(sig),
                     "cert_ll_packets_dl27": math.ceil(cert / 27), "cert_ll_packets_dl251": math.ceil(cert / 251),
                     "sign_ms": f"{avg_ms(lambda: sign(key)):.3f}",
                     "verify_ms": f"{avg_ms(lambda: verify(key, sig)):.3f}"})
    print(" | ".join(rows[0].keys()))
    for r in rows:
        print(" | ".join(str(v) for v in r.values()))
    os.makedirs("results", exist_ok=True)
    with open("results/bench.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("Wrote results/bench.csv")


if __name__ == "__main__":
    main()
