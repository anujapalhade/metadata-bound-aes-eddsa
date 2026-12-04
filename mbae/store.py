"""A minimal untrusted cloud object store.

The store keeps every version of every object so that a malicious provider can
swap, tamper with or roll back files exactly as the attack suite requires. It
also hosts a public-key directory, as many simple designs do.
"""
import copy


class CloudStore:
    def __init__(self):
        self.objects = {}   # file_id -> {"blob": bytes, "meta": dict, "sig": bytes|None}
        self.history = {}   # file_id -> list of earlier objects (oldest first)
        self.keydir = {}    # owner name -> raw Ed25519 public key (untrusted)

    def put(self, file_id, blob, meta, sig):
        if file_id in self.objects:
            self.history.setdefault(file_id, []).append(self.objects[file_id])
        self.objects[file_id] = {"blob": blob, "meta": dict(meta), "sig": sig}

    def get(self, file_id):
        obj = self.objects[file_id]
        return obj["blob"], dict(obj["meta"]), obj["sig"]

    def latest_meta(self, file_id):
        obj = self.objects.get(file_id)
        return dict(obj["meta"]) if obj else None

    # --- helpers used only by the attack suite (the provider's powers) ---
    def raw(self, file_id):
        return self.objects[file_id]

    def replace(self, file_id, obj):
        self.objects[file_id] = copy.deepcopy(obj)
