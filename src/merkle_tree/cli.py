"""Merkle Tree CLI. Leaves are text lines or hex."""
import argparse
import json
import sys

from merkle_tree.tree import proof, root, verify


def _leaves(args):
    if args.file:
        with open(args.file, "rb") as f:
            return [line.rstrip(b"\n") for line in f
                    if line.strip()]
    return [x.encode() for x in args.leaves]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="merkle-tree")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("root", "proof"):
        p = sub.add_parser(name)
        p.add_argument("leaves", nargs="*")
        p.add_argument("--file",
                       help="one leaf per line")
        p.add_argument("--double", action="store_true",
                       help="double-SHA256, Bitcoin style")
    sub.choices["proof"].add_argument(
        "--index", type=int, default=0)
    v = sub.add_parser("verify")
    v.add_argument("leaf")
    v.add_argument("root")
    v.add_argument("proof_json",
                   help='[["hex", true], ...]')
    v.add_argument("--double", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "verify":
            proof_list = [(bytes.fromhex(h), left)
                          for h, left in
                          json.loads(args.proof_json)]
            ok = verify(args.leaf.encode(), proof_list,
                        bytes.fromhex(args.root),
                        args.double)
            print("valid" if ok else "INVALID")
            return 0 if ok else 1
        leaves = _leaves(args)
        if not leaves:
            print("no leaves", file=sys.stderr)
            return 1
        if args.cmd == "root":
            print(root(leaves, args.double).hex())
            return 0
        result = {
            "root": root(leaves, args.double).hex(),
            "index": args.index,
            "proof": [[h.hex(), left] for h, left in
                      proof(leaves, args.index,
                            args.double)],
        }
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
