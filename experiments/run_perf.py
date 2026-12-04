"""E1: write and read time of B1, B2 and P for 1 KB to 100 MB.
E2: time of each step of P.  All operations are in memory, so the numbers
measure the client-side cryptography only (no disk or network)."""
import csv
import gc
import hashlib
import os
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mbae import AesEd25519Ct, AesOnly, CloudStore, MetadataBound, Owner, Reader
from mbae.models import canon

SIZES = [("1 KB", 1 << 10, 500), ("10 KB", 10 << 10, 500), ("100 KB", 100 << 10, 300),
         ("1 MB", 1 << 20, 100), ("10 MB", 10 << 20, 30), ("100 MB", 100 << 20, 10)]
WARMUP = 5
now = time.perf_counter_ns

raw = []
for label, size, runs in SIZES:
    data = os.urandom(size)
    setups = []
    for cls in (AesOnly, AesEd25519Ct, MetadataBound):
        store = CloudStore()
        alice = Owner("alice")
        setups.append((cls(store), store, alice, Reader([alice])))
    # The three models are interleaved run by run so that slow drifts of the
    # machine (caches, memory, other load) affect all of them equally.
    for r in range(WARMUP + runs):
        for model, store, alice, reader in setups:
            gc.disable()
            t0 = now(); model.put(alice, "doc", data); t1 = now()
            pt, _ = model.get(reader, "doc"); t2 = now()
            gc.enable()
            assert pt == data
            store.history.clear()
            if r >= WARMUP:
                raw.append({"size": label, "bytes": size, "model": model.name,
                            "run": r - WARMUP, "write_ms": (t1 - t0) / 1e6,
                            "read_ms": (t2 - t1) / 1e6})
    print(label, flush=True)
with open("results/perf_raw.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(raw[0]))
    w.writeheader()
    w.writerows(raw)

# Storage added per file (bytes beyond the plaintext), for a 1 MB file
stor = []
data = os.urandom(1 << 20)
for cls in (AesOnly, AesEd25519Ct, MetadataBound):
    store = CloudStore()
    m = cls(store)
    a = Owner("alice")
    m.put(a, "doc", data)
    blob, meta, sig = store.get("doc")
    extra = len(blob) - len(data) + len(canon(meta)) + (len(sig) if sig else 0)
    stor.append({"model": m.name, "ciphertext_overhead": len(blob) - len(data),
                 "metadata_bytes": len(canon(meta)), "signature_bytes": len(sig) if sig else 0,
                 "total_added_bytes": extra})
with open("results/storage.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(stor[0]))
    w.writeheader()
    w.writerows(stor)

# Step-by-step cost of the proposed model
steps = []
alice = Owner("alice")
for label, size, runs in [("1 MB", 1 << 20, 100), ("100 MB", 100 << 20, 10)]:
    data = os.urandom(size)
    acc = {}
    for r in range(WARMUP + runs):
        t = {}
        k = AESGCM.generate_key(256); n = os.urandom(12)
        aad = canon({"file": "doc", "owner": "alice", "version": 1})
        s = now(); ct = AESGCM(k).encrypt(n, data, aad); t["Encrypt (AES-GCM)"] = now() - s
        s = now(); h = hashlib.sha256(ct).hexdigest(); t["Hash (SHA-256)"] = now() - s
        s = now(); wn = os.urandom(12); wk = AESGCM(alice.kek).encrypt(wn, k, b"x"); t["Wrap / unwrap key"] = now() - s
        man = canon({"file": "doc", "version": 1, "owner": "alice", "nonce": n.hex(),
                     "wnonce": wn.hex(), "wkey": wk.hex(), "h": h, "size": len(ct),
                     "ts": 0, "prev": ""})
        s = now(); sig = alice.sk.sign(man); t["Sign / verify manifest"] = now() - s
        # read side
        s = now(); alice.pk.verify(sig, man); t["Sign / verify manifest"] += now() - s
        s = now(); hashlib.sha256(ct).hexdigest(); t["Hash (SHA-256)"] += now() - s
        s = now(); AESGCM(alice.kek).decrypt(wn, wk, b"x"); t["Wrap / unwrap key"] += now() - s
        s = now(); AESGCM(k).decrypt(n, ct, aad); t["Decrypt (AES-GCM)"] = now() - s
        if r >= WARMUP:
            for key, v in t.items():
                acc.setdefault(key, []).append(v / 1e6)
    for key, vals in acc.items():
        vals.sort()
        steps.append({"size": label, "step": key, "median_ms": vals[len(vals) // 2]})
    print("steps", label, flush=True)
with open("results/steps.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(steps[0]))
    w.writeheader()
    w.writerows(steps)
