import sys
sys.path.insert(0, "src")
from merkle_tree.tree import proof, root, verify

LEAVES = [f"leaf-{i}".encode() for i in range(7)]


def test_proofs_all_leaves():
    for double in (False, True):
        tree_root = root(LEAVES, double)
        for i, leaf in enumerate(LEAVES):
            assert verify(leaf, proof(LEAVES, i, double),
                          tree_root, double)
        assert not verify(b"forged",
                          proof(LEAVES, 0, double),
                          tree_root, double)


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
