"""Follow the path a real SLH-DSA signature takes up the hypertree (FIPS 205).

liboqs returns an opaque byte string. This module re-runs the *verification* of FIPS 205
(Alg. 20 ``slh_verify_internal``, with ``M' = 0x00 || 0x00 || M`` for the pure variants and an
empty context) in pure Python and records what the bytes decode to: the hash-derived
``idx_tree`` / ``idx_leaf``, the FORS signature, and one XMSS layer per hypertree level. It is
an oracle-checked replay, not a second implementation to trust: the tests require it to accept
genuine liboqs signatures of every registry set and to reject any one-byte change.

``Layer.ok`` semantics. Only the top root is comparable with a public value (``PK.root``), so a
single signature cannot tell which layer was damaged. With ``reference`` (a known-good signature
of the same message and key) faults are localised: layer j is ``ok`` when its signature bytes,
fed with the *reference's* input for that layer (its FORS public key for layer 0, its layer j-1
root otherwise), reproduce the reference's layer-j root, so one damaged layer does not turn the
layers above it red. ``fors_ok`` is the same comparison for the FORS public key. Without a
usable reference every layer and ``fors_ok`` simply carry ``valid``. A reference is unusable, and
ignored, when it has the wrong length or was randomised differently (another R gives another
``idx_tree`` / ``idx_leaf``, hence another path).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from .algorithms import get_algorithm

LG_W = 4
W = 1 << LG_W

# ADRS types (FIPS 205, Table 1)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


@dataclass(frozen=True)
class SlhParams:
    """One row of FIPS 205 Table 2 plus the hash family (``sha2`` or ``shake``)."""

    family: str
    n: int
    h: int
    d: int
    hp: int
    a: int
    k: int
    m: int

    @property
    def len1(self) -> int:
        return 2 * self.n

    @property
    def len(self) -> int:
        return self.len1 + 3

    @property
    def sig_len(self) -> int:
        return self.n * (1 + self.k * (self.a + 1) + self.d * (self.len + self.hp))


_ROWS = {
    "128s": (16, 63, 7, 9, 12, 14, 30),
    "128f": (16, 66, 22, 3, 6, 33, 34),
    "192f": (24, 66, 22, 3, 8, 33, 42),
    "256s": (32, 64, 8, 8, 14, 22, 47),
    "256f": (32, 68, 17, 4, 9, 35, 49),
}
PARAMS: dict[str, SlhParams] = {
    f"SLH-DSA-{name}-{size}": SlhParams(fam, *row)
    for fam, name in (("sha2", "SHA2"), ("shake", "SHAKE"))
    for size, row in _ROWS.items()
    if fam == "sha2" or size.startswith("128")
}


@dataclass
class Layer:
    index: int
    tree: int
    leaf: int
    ok: bool


@dataclass
class PathTrace:
    algorithm: str
    idx_tree: int
    idx_leaf: int
    layers: list[Layer]
    fors_ok: bool
    valid: bool
    layout: dict[str, tuple[int, int]]  # byte ranges: R, fors, layer0..layer{d-1} (or error)


# --------------------------------------------------------------------------- addresses


@dataclass
class Adrs:
    """FIPS 205 address: layer, tree, type and three type-specific words."""

    layer: int = 0
    tree: int = 0
    typ: int = 0
    w1: int = 0
    w2: int = 0
    w3: int = 0

    def to_bytes(self) -> bytes:
        return (
            self.layer.to_bytes(4, "big")
            + self.tree.to_bytes(12, "big")
            + self.typ.to_bytes(4, "big")
            + self.w1.to_bytes(4, "big")
            + self.w2.to_bytes(4, "big")
            + self.w3.to_bytes(4, "big")
        )

    def compressed(self) -> bytes:
        """The 22-byte ADRS^c of FIPS 205 §11.2.2 used by the SHA2 sets."""
        full = self.to_bytes()
        return full[3:4] + full[8:16] + full[19:20] + full[20:32]

    def retyped(self, typ: int, w1: int = 0) -> Adrs:
        return Adrs(self.layer, self.tree, typ, w1, 0, 0)


# --------------------------------------------------------------------------- hash families


def _mgf1(hash_fn: Callable[[bytes], bytes], seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hash_fn(seed + counter.to_bytes(4, "big"))
        counter += 1
    return out[:length]


class _Shake:
    def __init__(self, p: SlhParams):
        self.p = p

    def _h(self, data: bytes, out: int) -> bytes:
        return hashlib.shake_256(data).digest(out)

    def F(self, seed: bytes, adrs: Adrs, m: bytes) -> bytes:
        return self._h(seed + adrs.to_bytes() + m, self.p.n)

    def H(self, seed: bytes, adrs: Adrs, m1: bytes, m2: bytes) -> bytes:
        return self._h(seed + adrs.to_bytes() + m1 + m2, self.p.n)

    def Tl(self, seed: bytes, adrs: Adrs, m: bytes) -> bytes:
        return self._h(seed + adrs.to_bytes() + m, self.p.n)

    def H_msg(self, r: bytes, seed: bytes, root: bytes, msg: bytes) -> bytes:
        return self._h(r + seed + root + msg, self.p.m)


class _Sha2:
    def __init__(self, p: SlhParams):
        self.p = p
        self._big = hashlib.sha256 if p.n == 16 else hashlib.sha512  # H, T_l, H_msg
        self._big_block = 64 if p.n == 16 else 128

    def _pad(self, seed: bytes, block: int) -> bytes:
        return seed + bytes(block - len(seed))

    def F(self, seed: bytes, adrs: Adrs, m: bytes) -> bytes:
        data = self._pad(seed, 64) + adrs.compressed() + m
        return hashlib.sha256(data).digest()[: self.p.n]

    def H(self, seed: bytes, adrs: Adrs, m1: bytes, m2: bytes) -> bytes:
        data = self._pad(seed, self._big_block) + adrs.compressed() + m1 + m2
        return self._big(data).digest()[: self.p.n]

    def Tl(self, seed: bytes, adrs: Adrs, m: bytes) -> bytes:
        data = self._pad(seed, self._big_block) + adrs.compressed() + m
        return self._big(data).digest()[: self.p.n]

    def H_msg(self, r: bytes, seed: bytes, root: bytes, msg: bytes) -> bytes:
        inner = self._big(r + seed + root + msg).digest()
        return _mgf1(lambda x: self._big(x).digest(), r + seed + inner, self.p.m)


HashFamily = _Shake | _Sha2


def hash_family(p: SlhParams) -> HashFamily:
    return _Shake(p) if p.family == "shake" else _Sha2(p)


# --------------------------------------------------------------------------- FIPS 205 pieces


def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    """Alg. 4: the first ``out_len`` base-2^b digits of ``x`` (big-endian bit order)."""
    acc, bits, pos, out = 0, 0, 0, []
    for _ in range(out_len):
        while bits < b:
            acc = (acc << 8) | x[pos]
            pos += 1
            bits += 8
        bits -= b
        out.append((acc >> bits) & ((1 << b) - 1))
        acc &= (1 << bits) - 1
    return out


def split_digest(p: SlhParams, digest: bytes) -> tuple[int, int, bytes]:
    """Alg. 20: ``(idx_tree, idx_leaf, md)`` from the H_msg output."""
    md_len = (p.k * p.a + 7) // 8
    tree_len = (p.h - p.h // p.d + 7) // 8
    leaf_len = (p.h // p.d + 7) // 8
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len : md_len + tree_len], "big") % (1 << (p.h - p.hp))
    idx_leaf = int.from_bytes(digest[md_len + tree_len : md_len + tree_len + leaf_len], "big") % (
        1 << p.hp
    )
    return idx_tree, idx_leaf, md


def _chain(hf: HashFamily, x: bytes, start: int, steps: int, seed: bytes, adrs: Adrs) -> bytes:
    for j in range(start, start + steps):
        adrs.w3 = j
        x = hf.F(seed, adrs, x)
    return x


def _wots_pk_from_sig(
    hf: HashFamily, p: SlhParams, sig: bytes, msg: bytes, seed: bytes, adrs: Adrs
) -> bytes:
    digits = base_2b(msg, LG_W, p.len1)
    csum = sum(W - 1 - x for x in digits) << ((8 - ((3 * LG_W) % 8)) % 8)
    digits += base_2b(csum.to_bytes((3 * LG_W + 7) // 8, "big"), LG_W, 3)
    keypair = adrs.w1
    tmp = b""
    for i, digit in enumerate(digits):
        a = Adrs(adrs.layer, adrs.tree, WOTS_HASH, keypair, i, 0)
        tmp += _chain(hf, sig[i * p.n : (i + 1) * p.n], digit, W - 1 - digit, seed, a)
    return hf.Tl(seed, adrs.retyped(WOTS_PK, keypair), tmp)


def _xmss_pk_from_sig(
    hf: HashFamily, p: SlhParams, idx: int, sig: bytes, msg: bytes, seed: bytes, adrs: Adrs
) -> bytes:
    wots_len = p.len * p.n
    node = _wots_pk_from_sig(
        hf, p, sig[:wots_len], msg, seed, Adrs(adrs.layer, adrs.tree, WOTS_HASH, idx)
    )
    auth = sig[wots_len:]
    a = Adrs(adrs.layer, adrs.tree, TREE, 0, 0, idx)
    for k in range(p.hp):
        a.w2 = k + 1
        sibling = auth[k * p.n : (k + 1) * p.n]
        if (idx >> k) % 2 == 0:
            a.w3 //= 2
            node = hf.H(seed, a, node, sibling)
        else:
            a.w3 = (a.w3 - 1) // 2
            node = hf.H(seed, a, sibling, node)
    return node


def _fors_pk_from_sig(
    hf: HashFamily, p: SlhParams, sig: bytes, md: bytes, seed: bytes, adrs: Adrs
) -> bytes:
    indices = base_2b(md, p.a, p.k)
    keypair = adrs.w1
    roots = b""
    step = (p.a + 1) * p.n
    for i, idx in enumerate(indices):
        part = sig[i * step : (i + 1) * step]
        a = Adrs(adrs.layer, adrs.tree, FORS_TREE, keypair, 0, i * (1 << p.a) + idx)
        node = hf.F(seed, a, part[: p.n])
        auth = part[p.n :]
        for j in range(p.a):
            a.w2 = j + 1
            sibling = auth[j * p.n : (j + 1) * p.n]
            if (idx >> j) % 2 == 0:
                a.w3 //= 2
                node = hf.H(seed, a, node, sibling)
            else:
                a.w3 = (a.w3 - 1) // 2
                node = hf.H(seed, a, sibling, node)
        roots += node
    return hf.Tl(seed, adrs.retyped(FORS_ROOTS, keypair), roots)


def _layout(p: SlhParams) -> dict[str, tuple[int, int]]:
    out = {"R": (0, p.n)}
    pos = p.n
    fors_end = pos + p.k * (p.a + 1) * p.n
    out["fors"] = (pos, fors_end)
    pos = fors_end
    step = (p.len + p.hp) * p.n
    for j in range(p.d):
        out[f"layer{j}"] = (pos, pos + step)
        pos += step
    return out


def layout(algorithm: str) -> dict[str, tuple[int, int]]:
    """Byte ranges of R, FORS and each hypertree layer in a signature of ``algorithm``."""
    p = PARAMS.get(algorithm)
    if p is None:
        raise ValueError(f"{algorithm} is not a pure SLH-DSA parameter set")
    return _layout(p)


@dataclass
class _Replay:
    idx_tree: int
    idx_leaf: int
    trees: list[tuple[int, int]]
    fors_pk: bytes
    roots: list[bytes]
    valid: bool


def _replay(
    p: SlhParams,
    message: bytes,
    sig: bytes,
    pk: bytes,
    layout: dict[str, tuple[int, int]],
    anchor: _Replay | None = None,
) -> _Replay:
    hf = hash_family(p)
    seed, root = pk[: p.n], pk[p.n :]
    r = sig[: p.n]
    digest = hf.H_msg(r, seed, root, b"\x00\x00" + message)
    idx_tree, idx_leaf, md = split_digest(p, digest)
    tree, leaf = idx_tree, idx_leaf
    adrs = Adrs(0, tree, FORS_TREE, leaf)
    lo, hi = layout["fors"]
    fors_pk = _fors_pk_from_sig(hf, p, sig[lo:hi], md, seed, adrs)
    node = fors_pk if anchor is None else anchor.fors_pk
    trees, roots = [], []
    for j in range(p.d):
        lo, hi = layout[f"layer{j}"]
        trees.append((tree, leaf))
        node = _xmss_pk_from_sig(hf, p, leaf, sig[lo:hi], node, seed, Adrs(j, tree))
        roots.append(node)
        if anchor is not None:
            node = anchor.roots[j]
        leaf = tree % (1 << p.hp)
        tree >>= p.hp
    return _Replay(idx_tree, idx_leaf, trees, fors_pk, roots, node == root)


def trace_signature(
    algorithm: str,
    message: bytes,
    signature: bytes,
    public_key: bytes,
    reference: bytes | None = None,
) -> PathTrace:
    """Verify ``signature`` with FIPS 205 and report the decoded hypertree path.

    ``reference`` is an optional known-good signature of the same message and key; see the
    module docstring for how it changes ``Layer.ok`` / ``fors_ok``. Wrong-length inputs give
    ``valid=False`` with an ``error`` entry in ``layout``. Non-bytes input or an unknown or
    non-SLH-DSA algorithm raises ``ValueError``.
    """
    for value in (message, signature, public_key):
        if not isinstance(value, (bytes, bytearray)):
            raise ValueError("message, signature and public_key must be bytes-like")
    if reference is not None and not isinstance(reference, (bytes, bytearray)):
        raise ValueError("reference must be bytes-like or None")
    get_algorithm(algorithm)  # unknown name -> ValueError
    p = PARAMS.get(algorithm)
    if p is None:
        raise ValueError(f"{algorithm} is not a pure SLH-DSA parameter set")
    message, signature, public_key = bytes(message), bytes(signature), bytes(public_key)
    if len(signature) != p.sig_len or len(public_key) != 2 * p.n:
        return PathTrace(algorithm, 0, 0, [], False, False, {"error": (0, 0)})
    layout = _layout(p)
    run = _replay(p, message, signature, public_key, layout)
    ref = None
    if reference is not None and len(reference) == p.sig_len:
        ref = _replay(p, message, bytes(reference), public_key, layout)
        if (ref.idx_tree, ref.idx_leaf) != (run.idx_tree, run.idx_leaf):
            ref = None
    if ref is not None:
        local = _replay(p, message, signature, public_key, layout, anchor=ref)
        fors_ok = run.fors_pk == ref.fors_pk
        oks = [a == b for a, b in zip(local.roots, ref.roots, strict=True)]
    else:
        fors_ok = run.valid
        oks = [run.valid] * p.d
    layers = [Layer(j, t, lf, oks[j]) for j, (t, lf) in enumerate(run.trees)]
    return PathTrace(algorithm, run.idx_tree, run.idx_leaf, layers, fors_ok, run.valid, layout)
