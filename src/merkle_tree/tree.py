"""Merkle tree over SHA256 leaves.

Leaves are hashed once (or twice with double=True,
Bitcoin style). Odd levels duplicate the last node,
also Bitcoin style. Proofs are sibling hashes with
side markers.
"""
import hashlib


def _hash(data: bytes, double: bool) -> bytes:
    digest = hashlib.sha256(data).digest()
    return hashlib.sha256(digest).digest() \
        if double else digest


def leaf_hash(data: bytes, double: bool = False) -> bytes:
    return _hash(data, double)


def _levels(hashes: list, double: bool) -> list:
    levels = [hashes]
    while len(levels[-1]) > 1:
        level = levels[-1]
        if len(level) % 2:
            level = level + [level[-1]]
        levels.append([
            _hash(level[i] + level[i + 1], double)
            for i in range(0, len(level), 2)])
    return levels


def root(leaves: list, double: bool = False) -> bytes:
    if not leaves:
        raise ValueError("no leaves")
    hashes = [leaf_hash(x, double) for x in leaves]
    return _levels(hashes, double)[-1][0]


def proof(leaves: list, index: int,
          double: bool = False) -> list:
    """[(sibling_hash, sibling_is_left), ...]"""
    if not 0 <= index < len(leaves):
        raise ValueError("index out of range")
    hashes = [leaf_hash(x, double) for x in leaves]
    result = []
    for level in _levels(hashes, double)[:-1]:
        if len(level) % 2:
            level = level + [level[-1]]
        sibling = index ^ 1
        result.append((level[sibling], sibling < index))
        index //= 2
    return result


def verify(leaf: bytes, proof_list: list,
           expected_root: bytes,
           double: bool = False) -> bool:
    node = leaf_hash(leaf, double)
    for sibling, is_left in proof_list:
        pair = sibling + node if is_left else node + sibling
        node = _hash(pair, double)
    return node == expected_root
