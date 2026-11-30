"""SLH-DSA path trace: a pure-Python FIPS 205 verifier must accept real liboqs signatures."""

import hashlib

import pytest

from pqc_sign import slhdsa_trace as st
from pqc_sign.crypto_wrapper import UnifiedSigner

SETS = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
]
MESSAGE = b"inside the algorithm"


@pytest.fixture(scope="module")
def signed():
    out = {}
    for name in SETS:
        with UnifiedSigner(name) as s:
            kp = s.generate_keypair()
            out[name] = (kp.public_key, s.sign(MESSAGE), s.sign(MESSAGE))
    return out


def test_params_cover_the_pure_sets():
    assert set(st.PARAMS) == set(SETS)
    p = st.PARAMS["SLH-DSA-SHA2-128s"]
    assert (p.n, p.h, p.d, p.hp, p.a, p.k, p.m) == (16, 63, 7, 9, 12, 14, 30)
    assert st.PARAMS["SLH-DSA-SHAKE-128f"].m == 34
    assert st.PARAMS["SLH-DSA-SHA2-256f"].k == 35


def test_base_2b():
    assert st.base_2b(b"\x12\x34", 4, 4) == [1, 2, 3, 4]
    assert st.base_2b(b"\xff\x00", 8, 1) == [255]
    assert st.base_2b(b"\xa5", 4, 1) == [10]
    assert st.base_2b(b"\xff\xff\xff", 12, 2) == [4095, 4095]


def test_compressed_adrs_layout():
    adrs = st.Adrs(layer=3, tree=0x0102030405060708, typ=2, w1=7, w2=9, w3=11)
    full = adrs.to_bytes()
    assert len(full) == 32
    assert full[0:4] == (3).to_bytes(4, "big")
    assert full[4:16] == (0x0102030405060708).to_bytes(12, "big")
    comp = adrs.compressed()
    assert len(comp) == 22
    assert comp == b"\x03" + bytes.fromhex("0102030405060708") + b"\x02" + full[20:32]


def test_h_msg_split_sizes():
    p = st.PARAMS["SLH-DSA-SHA2-128f"]
    idx_tree, idx_leaf, md = st.split_digest(p, bytes(range(p.m)))
    assert len(md) == (p.k * p.a + 7) // 8 == 25
    assert idx_tree == int.from_bytes(bytes(range(25, 33)), "big") % (1 << 63)
    assert idx_leaf == bytes(range(p.m))[33] % 8


@pytest.mark.parametrize("name", SETS)
def test_real_liboqs_signatures_verify(name, signed):
    pk, sig, _ = signed[name]
    p = st.PARAMS[name]
    tr = st.trace_signature(name, MESSAGE, sig, pk)
    assert tr.valid is True and tr.fors_ok is True
    assert len(tr.layers) == p.d
    assert 0 <= tr.idx_tree < 1 << (p.h - p.hp) and 0 <= tr.idx_leaf < 1 << p.hp
    assert all(layer.ok for layer in tr.layers)
    assert tr.layers[0].leaf == tr.idx_leaf and tr.layers[0].tree == tr.idx_tree
    assert tr.layers[1].tree == tr.idx_tree >> p.hp


@pytest.mark.parametrize("name", SETS)
def test_any_byte_change_is_rejected(name, signed):
    pk, sig, _ = signed[name]
    for pos in (0, len(sig) // 2, len(sig) - 1):
        bad = bytearray(sig)
        bad[pos] ^= 1
        assert st.trace_signature(name, MESSAGE, bytes(bad), pk).valid is False
    assert st.trace_signature(name, MESSAGE + b"!", sig, pk).valid is False


@pytest.mark.parametrize("name", SETS)
def test_one_byte_change_is_located(name, signed):
    pk, sig, ref = signed[name]
    tr0 = st.trace_signature(name, MESSAGE, sig, pk)
    d = st.PARAMS[name].d
    for i in range(d):
        lo, hi = tr0.layout[f"layer{i}"]
        bad = bytearray(sig)
        bad[(lo + hi) // 2] ^= 1
        tr = st.trace_signature(name, MESSAGE, bytes(bad), pk, reference=sig)
        assert tr.valid is False and tr.fors_ok is True
        assert [layer.ok for layer in tr.layers] == [j != i for j in range(d)]
    lo, hi = tr0.layout["fors"]
    bad = bytearray(sig)
    bad[lo + 5] ^= 1
    tr = st.trace_signature(name, MESSAGE, bytes(bad), pk, reference=sig)
    assert tr.fors_ok is False and tr.valid is False
    assert all(layer.ok for layer in tr.layers)
    # a different signature of the same message is valid in its own right
    assert st.trace_signature(name, MESSAGE, ref, pk).valid is True


def test_reference_with_other_randomness_is_ignored(signed):
    name = "SLH-DSA-SHA2-128f"
    pk, sig, other = signed[name]
    assert st.trace_signature(name, MESSAGE, sig, pk, reference=other).valid
    bad = bytearray(sig)
    bad[40] ^= 1
    tr = st.trace_signature(name, MESSAGE, bytes(bad), pk, reference=other)
    assert not tr.valid and not tr.fors_ok and not any(layer.ok for layer in tr.layers)


def test_without_reference_ok_equals_valid(signed):
    name = "SLH-DSA-SHA2-128f"
    pk, sig, _ = signed[name]
    bad = bytearray(sig)
    bad[40] ^= 1
    tr = st.trace_signature(name, MESSAGE, bytes(bad), pk)
    assert not tr.valid and not any(layer.ok for layer in tr.layers) and not tr.fors_ok


def test_message_change_changes_path(signed):
    name = "SLH-DSA-SHA2-128f"
    pk, sig, _ = signed[name]
    paths = {
        (t.idx_tree, t.idx_leaf)
        for t in (st.trace_signature(name, bytes([i]) * 8, sig, pk) for i in range(6))
    }
    assert len(paths) > 1


@pytest.mark.parametrize("name", SETS)
def test_layout_sizes_match_liboqs(name, signed):
    pk, sig, _ = signed[name]
    tr = st.trace_signature(name, MESSAGE, sig, pk)
    ranges = sorted(tr.layout.values())
    assert ranges[0][0] == 0 and ranges[-1][1] == len(sig)
    assert all(a[1] == b[0] for a, b in zip(ranges, ranges[1:], strict=False))
    assert tr.layout["R"] == (0, st.PARAMS[name].n)
    assert len([k for k in tr.layout if k.startswith("layer")]) == st.PARAMS[name].d


def test_bad_lengths_do_not_raise(signed):
    name = "SLH-DSA-SHA2-128f"
    pk, sig, _ = signed[name]
    tr = st.trace_signature(name, MESSAGE, sig[:-1], pk)
    assert tr.valid is False and "error" in tr.layout and tr.layers == []
    tr = st.trace_signature(name, MESSAGE, sig, pk[:-1])
    assert tr.valid is False and "error" in tr.layout


def test_bad_arguments_raise(signed):
    pk, sig, _ = signed["SLH-DSA-SHA2-128f"]
    with pytest.raises(ValueError):
        st.trace_signature("ML-DSA-44", MESSAGE, sig, pk)
    with pytest.raises(ValueError):
        st.trace_signature("SLH-DSA-SHA2-128f", MESSAGE, "sig", pk)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        st.trace_signature("SLH-DSA-SHA2-128f", MESSAGE, sig, pk, reference="x")  # type: ignore[arg-type]


def test_hash_families_differ():
    p1, p5 = st.PARAMS["SLH-DSA-SHA2-128f"], st.PARAMS["SLH-DSA-SHA2-256f"]
    a = st.Adrs(0, 0, 0, 0, 0, 0)
    seed16, seed32 = bytes(16), bytes(32)
    f1 = st.hash_family(p1).F(seed16, a, bytes(16))
    assert f1 == hashlib.sha256(seed16 + bytes(48) + a.compressed() + bytes(16)).digest()[:16]
    h5 = st.hash_family(p5).H(seed32, a, bytes(32), bytes(32))
    assert h5 == hashlib.sha512(seed32 + bytes(96) + a.compressed() + bytes(64)).digest()[:32]


def test_malformed_reference_falls_back_to_valid(signed):
    name = "SLH-DSA-SHA2-128f"
    pk, sig, _ = signed[name]
    tr = st.trace_signature(name, MESSAGE, sig, pk, reference=b"short")
    assert tr.valid and all(layer.ok for layer in tr.layers)


def test_public_layout_matches_the_trace_layout():

    for name, p in st.PARAMS.items():
        lay = st.layout(name)
        assert lay["R"] == (0, p.n) and len([k for k in lay if k.startswith("layer")]) == p.d
        assert max(hi for _, hi in lay.values()) == p.sig_len
    with pytest.raises(ValueError, match="not a pure SLH-DSA"):
        st.layout("ML-DSA-44")
