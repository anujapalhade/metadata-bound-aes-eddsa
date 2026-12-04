import os
import pytest
from mbae import CloudStore, Owner, Reader, Rejected, all_models


@pytest.mark.parametrize("idx", range(9))
def test_round_trip(idx):
    store = CloudStore()
    model = all_models(store)[idx]
    alice = Owner("alice")
    reader = Reader([alice])
    for size in (0, 1, 4096, 100_000):
        data = os.urandom(size)
        model.put(alice, "doc", data)
        pt, meta = model.get(reader, "doc")
        assert pt == data


def test_proposed_rejects_swapped_file():
    store = CloudStore()
    model = all_models(store)[2]
    alice = Owner("alice")
    reader = Reader([alice])
    model.put(alice, "a", b"first")
    model.put(alice, "b", b"second")
    store.objects["a"] = store.objects["b"]
    with pytest.raises(Rejected) as e:
        model.get(reader, "a")
    assert e.value.code == "E_META"


def test_registry_blocks_nonce_reuse():
    store = CloudStore()
    model = all_models(store)[2]
    alice = Owner("alice")
    n = os.urandom(12)
    model.put(alice, "x", b"one", nonce=n)
    with pytest.raises(Rejected) as e:
        model.put(alice, "y", b"two", nonce=n)
    assert e.value.code == "E_NONCE"
