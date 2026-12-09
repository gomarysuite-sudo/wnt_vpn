"""Trusted offline import of signed agent receipts. No public receipt API."""
import argparse
import json
from pathlib import Path

from .agent_export import read_private_key as read_protected_pem
from .agent_receipts import ReceiptError, import_signed_receipt
from .db import Database


def main():
    parser = argparse.ArgumentParser(description="WNT import signed VPS observation")
    parser.add_argument("--receipt", required=True, help="Signed receipt file")
    parser.add_argument("--server-id", required=True, help="Operator-pinned expected VPS UUID")
    parser.add_argument("--trusted-node-key", required=True, help="Protected Ed25519 PEM key for this VPS")
    args = parser.parse_args()
    try:
        key = read_protected_pem(args.trusted_node_key)
        raw = Path(args.receipt).read_bytes()
        outcome = import_signed_receipt(Database(), raw, key, args.server_id)
    except (ReceiptError, OSError, ValueError):
        parser.exit(1, "WNT receipt import rejected or failed\n")
    print(json.dumps(outcome, sort_keys=True))


if __name__ == "__main__":
    main()
