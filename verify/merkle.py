# RFC 9162 Merkle tree hashing and proof verification for the Thesis proof log, in pure Python (standard library only).
"""The log's tree: leaves hashed as SHA-256(0x00 || leaf), interior nodes as SHA-256(0x01 || left || right), the tree head MTH of RFC 9162 section 2.1.1, and the inclusion and consistency checks of sections 2.1.3.2 and 2.1.4.2."""

import hashlib
import json


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def leaf_hash(leaf: bytes) -> bytes:
    return sha256(b"\x00", leaf)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01", left, right)


def root(leaf_hashes: list, lo: int = 0, hi: int | None = None) -> bytes:
    """MTH over leaf hashes lo..hi-1; the empty tree's head is SHA-256 of nothing."""
    hi = len(leaf_hashes) if hi is None else hi
    n = hi - lo
    if n == 0:
        return sha256()
    if n == 1:
        return leaf_hashes[lo]
    k = 1
    while k * 2 < n:
        k *= 2
    return node_hash(root(leaf_hashes, lo, lo + k), root(leaf_hashes, lo + k, hi))


def verify_inclusion(index: int, size: int, leaf: bytes, path: list, root_hash: bytes) -> bool:
    """RFC 9162 section 2.1.3.2: does `path` lead from leaf `index` to `root_hash` in the tree of `size` leaves?"""
    if index < 0 or index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root_hash


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, proof: list) -> bool:
    """RFC 9162 section 2.1.4.2: is the tree of `first` leaves (head `first_root`) a prefix of the tree of `second` leaves (head `second_root`)?"""
    if first == second:
        return not proof and first_root == second_root
    if first == 0:
        return not proof
    if first > second or not proof:
        return False
    path = [first_root] + list(proof) if first & (first - 1) == 0 else list(proof)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0


def canonical_json(value) -> str:
    """Sorted keys, no spaces, UTF-8 kept as is: the bytes the desk hashes a leaf from (integers only, no floats)."""
    if isinstance(value, float):
        raise TypeError("canonical JSON takes integers only")
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical_json(value[k]) for k in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False)
