"""E4: Ed25519, ECDSA-P256 and RSA-2048-PSS on the same library and the same
manifest (1,000 timed runs after 50 warm-up runs)."""
import csv
import statistics
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from mbae.models import canon

MAN = canon({"file": "reports/q3-summary.pdf", "version": 12, "owner": "alice",
             "nonce": "00" * 12, "wnonce": "11" * 12, "wkey": "22" * 48, "h": "33" * 32,
             "size": 1048592, "ts": 1764806400, "prev": "44" * 32})
RUNS, WARM = 1000, 50
now = time.perf_counter_ns


def bench(sign, verify):
    s_t, v_t = [], []
    for i in range(WARM + RUNS):
        a = now(); sig = sign(MAN); b = now(); verify(sig, MAN); c = now()
        if i >= WARM:
            s_t.append((b - a) / 1e3); v_t.append((c - b) / 1e3)
    return s_t, v_t, len(sig)


def q95(x):
    return statistics.quantiles(x, n=20)[18]


ed = ed25519.Ed25519PrivateKey.generate()
p256 = ec.generate_private_key(ec.SECP256R1())
rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
cases = [
    ("Ed25519", lambda m: ed.sign(m), lambda s, m: ed.public_key().verify(s, m),
     ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
    ("ECDSA P-256", lambda m: p256.sign(m, ec.ECDSA(hashes.SHA256())),
     lambda s, m: p256.public_key().verify(s, m, ec.ECDSA(hashes.SHA256())),
     p256.public_key().public_bytes(serialization.Encoding.X962,
                                    serialization.PublicFormat.CompressedPoint)),
    ("RSA-2048-PSS", lambda m: rk.sign(m, pss, hashes.SHA256()),
     lambda s, m: rk.public_key().verify(s, m, pss, hashes.SHA256()),
     rk.public_key().public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)),
]
rows = []
for name, sg, vf, pub in cases:
    s_t, v_t, slen = bench(sg, vf)
    rows.append({"scheme": name, "sign_median_us": statistics.median(s_t), "sign_p95_us": q95(s_t),
                 "verify_median_us": statistics.median(v_t), "verify_p95_us": q95(v_t),
                 "signature_bytes": slen, "public_key_bytes": len(pub),
                 "deterministic": name == "Ed25519"})
    print(rows[-1], flush=True)
with open("results/signatures.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
print("manifest bytes:", len(MAN))
