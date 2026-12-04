"""Security models compared in the paper.

B1  AesOnly        AES-256-GCM, one long-term key per owner, random 96-bit nonce.
B2  AesEd25519Ct   B1 + Ed25519 signature over SHA-256(nonce || ciphertext);
                   public key read from the cloud key directory.
P   MetadataBound  Proposed MB-AES-EdDSA: per-file key wrapped under a KEK,
                   file metadata bound as GCM associated data, Ed25519-signed
                   canonical manifest, pinned owner key and a nonce registry.
                   Each component can be switched off for the ablation study.
"""
import hashlib
import json
import os
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def canon(obj):
    """Canonical JSON (sorted keys, no spaces, UTF-8).

    For the ASCII strings and integers used in manifests this gives the same
    bytes as the JSON Canonicalization Scheme (RFC 8785).
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def raw_pub(pk):
    return pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def digest_nonce_ct(nonce, ct):
    """SHA-256(nonce || ct) without copying the ciphertext."""
    h = hashlib.sha256(nonce)
    h.update(ct)
    return h.digest()


class Rejected(Exception):
    """Raised when a write or read is refused. `code` names the failed check."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Owner:
    """A data owner: signing key, long-term data key, key-encryption key."""

    def __init__(self, name, sk=None, data_key=None, kek=None):
        self.name = name
        self.sk = sk or Ed25519PrivateKey.generate()
        self.pk = self.sk.public_key()
        self.data_key = data_key or AESGCM.generate_key(256)  # used by B1, B2, P-KEY
        self.kek = kek or AESGCM.generate_key(256)            # wraps per-file keys
        self.used_nonces = set()                              # nonce registry


class Reader:
    """An authorised reader: holds the decryption keys and a pinned-key store."""

    def __init__(self, owners):
        self.data_keys = {o.name: o.data_key for o in owners}
        self.keks = {o.name: o.kek for o in owners}
        self.trust = {o.name: raw_pub(o.pk) for o in owners}  # obtained out of band


# --------------------------------------------------------------------------- B1
class AesOnly:
    name = "B1 AES-GCM"

    def __init__(self, store):
        self.store = store

    def _next_version(self, file_id):
        m = self.store.latest_meta(file_id)
        return (m["version"] + 1) if m else 1

    def put(self, owner, file_id, data, nonce=None):
        n = nonce or os.urandom(12)
        ct = AESGCM(owner.data_key).encrypt(n, data, None)
        meta = {"file": file_id, "version": self._next_version(file_id),
                "owner": owner.name, "nonce": n.hex()}
        self.store.put(file_id, ct, meta, None)

    def get(self, reader, file_id):
        ct, meta, _ = self.store.get(file_id)
        try:
            pt = AESGCM(reader.data_keys[meta["owner"]]).decrypt(
                bytes.fromhex(meta["nonce"]), ct, None)
        except (InvalidTag, KeyError):
            raise Rejected("E_TAG")
        return pt, meta


# --------------------------------------------------------------------------- B2
class AesEd25519Ct(AesOnly):
    name = "B2 AES-GCM+Ed25519 (ciphertext)"

    def put(self, owner, file_id, data, nonce=None):
        n = nonce or os.urandom(12)
        ct = AESGCM(owner.data_key).encrypt(n, data, None)
        sig = owner.sk.sign(digest_nonce_ct(n, ct))
        meta = {"file": file_id, "version": self._next_version(file_id),
                "owner": owner.name, "nonce": n.hex()}
        self.store.keydir[owner.name] = raw_pub(owner.pk)   # publish key in the cloud
        self.store.put(file_id, ct, meta, sig)

    def get(self, reader, file_id):
        ct, meta, sig = self.store.get(file_id)
        try:
            pk = Ed25519PublicKey.from_public_bytes(self.store.keydir[meta["owner"]])
            pk.verify(sig, digest_nonce_ct(bytes.fromhex(meta["nonce"]), ct))
        except (InvalidSignature, KeyError, ValueError, TypeError):
            raise Rejected("E_SIG")
        return super().get(reader, file_id)


# ---------------------------------------------------------------------------- P
class MetadataBound:
    """Proposed MB-AES-EdDSA model. Flags switch components off for ablation."""

    def __init__(self, store, sign=True, aad=True, per_file_key=True,
                 registry=True, pin=True, name=None):
        self.store = store
        self.sign, self.aad, self.per_file_key = sign, aad, per_file_key
        self.registry, self.pin = registry, pin
        self.name = name or "P MB-AES-EdDSA"

    @staticmethod
    def _aad(file_id, version, owner):
        return canon({"file": file_id, "owner": owner, "version": version})

    def put(self, owner, file_id, data, nonce=None):
        latest = self.store.latest_meta(file_id)
        v = latest["version"] + 1 if latest else 1
        prev = sha256(canon(latest)) if latest else ""
        n = nonce or os.urandom(12)
        if self.registry:                                   # check W1
            if n in owner.used_nonces:
                raise Rejected("E_NONCE")
            owner.used_nonces.add(n)
        k = AESGCM.generate_key(256) if self.per_file_key else owner.data_key
        aad = self._aad(file_id, v, owner.name) if self.aad else None
        ct = AESGCM(k).encrypt(n, data, aad)
        wn, wk = b"", b""
        if self.per_file_key:                               # wrap k under the KEK
            wn = os.urandom(12)
            wk = AESGCM(owner.kek).encrypt(wn, k, canon({"file": file_id, "version": v}))
        man = {"file": file_id, "version": v, "owner": owner.name, "nonce": n.hex(),
               "wnonce": wn.hex(), "wkey": wk.hex(), "h": sha256(ct), "size": len(ct),
               "ts": int(time.time()), "prev": prev}
        sig = owner.sk.sign(canon(man)) if self.sign else None
        if not self.pin:
            self.store.keydir[owner.name] = raw_pub(owner.pk)
        self.store.put(file_id, ct, man, sig)

    def get(self, reader, file_id):
        ct, man, sig = self.store.get(file_id)
        if self.sign:                                       # check R1: signature
            try:
                raw = (reader.trust if self.pin else self.store.keydir)[man["owner"]]
                Ed25519PublicKey.from_public_bytes(raw).verify(sig, canon(man))
            except (InvalidSignature, KeyError, ValueError, TypeError):
                raise Rejected("E_SIG")
        if man.get("file") != file_id:                      # check R2: right file
            raise Rejected("E_META")
        if sha256(ct) != man.get("h"):                      # check R3: hash
            raise Rejected("E_HASH")
        try:                                                # check R4: unwrap key
            if self.per_file_key:
                k = AESGCM(reader.keks[man["owner"]]).decrypt(
                    bytes.fromhex(man["wnonce"]), bytes.fromhex(man["wkey"]),
                    canon({"file": file_id, "version": man["version"]}))
            else:
                k = reader.data_keys[man["owner"]]
        except (InvalidTag, KeyError, ValueError):
            raise Rejected("E_KEY")
        aad = self._aad(file_id, man["version"], man["owner"]) if self.aad else None
        try:                                                # check R5: GCM tag
            pt = AESGCM(k).decrypt(bytes.fromhex(man["nonce"]), ct, aad)
        except (InvalidTag, ValueError):
            raise Rejected("E_TAG")
        return pt, man


def all_models(store):
    """The three main models, five single-component ablations and one double ablation."""
    return [
        AesOnly(store),
        AesEd25519Ct(store),
        MetadataBound(store),
        MetadataBound(store, sign=False, name="P-SIG (no signed manifest)"),
        MetadataBound(store, aad=False, name="P-AAD (no metadata AAD)"),
        MetadataBound(store, per_file_key=False, name="P-KEY (one long-term key)"),
        MetadataBound(store, registry=False, name="P-REG (no nonce registry)"),
        MetadataBound(store, pin=False, name="P-PIN (key from cloud directory)"),
        MetadataBound(store, per_file_key=False, registry=False,
                      name="P-KEY-REG (both nonce defences removed)"),
    ]
