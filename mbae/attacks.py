"""Executed attacks. The cloud provider is fully malicious; the insider is an
authorised reader who holds decryption keys but not the owner's signing key.

Each function runs one trial against one model and returns True when the attack
is defeated (the write or read is refused, or, for nonce reuse, nothing leaks).
"""
import copy
import os
import random

from .models import Owner, Rejected, sha256
from .store import CloudStore


def _setup(model_factory, n_files=2, size=4096):
    store = CloudStore()
    model = model_factory(store)
    alice = Owner("alice")
    bob = Owner("bob")
    from .models import Reader
    reader = Reader([alice, bob])
    files = {}
    for i in range(n_files):
        fid = f"f{i}"
        data = os.urandom(size)
        model.put(alice, fid, data)
        files[fid] = data
    return store, model, alice, bob, reader, files


def _read(model, reader, fid):
    try:
        model.get(reader, fid)
        return False                      # accepted -> attack not detected
    except Rejected:
        return True


def a1_tamper(factory):
    """Flip one random bit of the stored ciphertext (and fix an unsigned hash)."""
    store, model, *_ , reader, _ = _setup(factory)
    obj = store.raw("f0")
    b = bytearray(obj["blob"])
    i = random.randrange(len(b))
    b[i] ^= 1 << random.randrange(8)
    obj["blob"] = bytes(b)
    if "h" in obj["meta"] and obj["sig"] is None:
        obj["meta"]["h"] = sha256(obj["blob"])          # strongest attacker
    return _read(model, reader, "f0")


def a2_swap(factory):
    """Serve file f1 when f0 is requested, relabelled as f0."""
    store, model, *_ , reader, _ = _setup(factory)
    other = copy.deepcopy(store.raw("f1"))
    other["meta"]["file"] = "f0"
    store.replace("f0", other)
    return _read(model, reader, "f0")


def a3_metadata(factory):
    """Change the stored version number of f0 (the reader would trust it)."""
    store, model, *_ , reader, _ = _setup(factory)
    obj = store.raw("f0")
    obj["meta"]["version"] += random.randint(1, 9)
    return _read(model, reader, "f0")


def a4_forge(factory):
    """Insider forges a new version of Alice's file signed with his own key
    and, through the provider, replaces Alice's key in the cloud directory."""
    store, model, alice, bob, reader, _ = _setup(factory)
    impostor = Owner("alice", data_key=alice.data_key, kek=alice.kek)  # insider's keys
    try:
        # put() publishes the impostor's key wherever the model reads keys
        # from the cloud directory, which is exactly the provider's substitution.
        model.put(impostor, "f0", b"FORGED" + os.urandom(64))
    except Rejected:
        return True
    return _read(model, reader, "f0")


def a5_nonce_reuse(factory):
    """Owner's client is forced to reuse a nonce for two different files.
    Defeated if the write is refused or the ciphertexts do not leak P1 xor P2."""
    store = CloudStore()
    model = factory(store)
    alice = Owner("alice")
    n = os.urandom(12)
    p1, p2 = os.urandom(4096), os.urandom(4096)
    try:
        model.put(alice, "x1", p1, nonce=n)
        model.put(alice, "x2", p2, nonce=n)
    except Rejected:
        return True
    c1, c2 = store.raw("x1")["blob"][:4096], store.raw("x2")["blob"][:4096]
    leaked = bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(p1, p2))
    return not leaked


def a6_rollback(factory):
    """Serve the older, correctly signed version 1 after version 2 was written."""
    store, model, alice, bob, reader, _ = _setup(factory, n_files=1)
    model.put(alice, "f0", os.urandom(4096))
    store.replace("f0", store.history["f0"][-1])
    return _read(model, reader, "f0")


def normal_read(factory):
    """No attack. Returns True if the genuine file was wrongly rejected."""
    store, model, *_ , reader, files = _setup(factory, n_files=1)
    try:
        pt, _ = model.get(reader, "f0")
        return pt != files["f0"]
    except Rejected:
        return True


ATTACKS = [
    ("A1 Ciphertext tampering", a1_tamper),
    ("A2 File swapping", a2_swap),
    ("A3 Metadata tampering", a3_metadata),
    ("A4 Key substitution and forgery", a4_forge),
    ("A5 Nonce reuse", a5_nonce_reuse),
    ("A6 Rollback to older version", a6_rollback),
]
