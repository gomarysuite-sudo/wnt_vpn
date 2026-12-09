"""Operator-only registration of a fixed per-VPS receipt-verification key."""
import argparse

from .agent_export import read_private_key as read_protected_pem
from .db import Database
from .node_identity import NodeIdentityError, enroll_node_identity


def main():
    parser = argparse.ArgumentParser(description="WNT pin a VPS receipt signing identity")
    parser.add_argument("--server-id", required=True, help="Existing VPS UUID")
    parser.add_argument("--trusted-node-key", required=True, help="Owner-only local Ed25519 public PEM")
    args = parser.parse_args()
    try:
        pem = read_protected_pem(args.trusted_node_key)
        outcome = enroll_node_identity(Database(), args.server_id, pem)
    except (NodeIdentityError, ValueError, OSError):
        parser.exit(1, "WNT node identity enrollment rejected or failed\n")
    print("VPS receipt verification key pinned:", outcome["server_id"], outcome["fingerprint"])


if __name__ == "__main__":
    main()
