# Merkle Tree

Generic Merkle trees from the command line: root computation, inclusion proofs, and verification. Single or double SHA256 (Bitcoin style), odd levels duplicate the last node.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/merkle-tree.git
```

## Usage

```bash
merkle-tree root alice bob carol dave
merkle-tree proof alice bob carol dave --index 2
merkle-tree verify carol <root-hex> '[["<hex>", false]]'
```

## Notes

- A proof is logarithmic: 1,000,000 leaves need 20 sibling hashes to convince a verifier.
- Leaf encoding is your choice (text lines here); both sides must hash identical bytes.

## License

MIT
