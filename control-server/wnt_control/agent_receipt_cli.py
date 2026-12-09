"""Trusted offline import of signed agent receipts. No public receipt API."""
import argparse
import json
from pathlib import Path

from .agent_receipts import ReceiptError
from .node_identity import import_with_pinned_identity
from .db import Database


def main():
    parser = argparse.ArgumentParser(description="WNT import signed VPS observation")
    parser.add_argument("--receipt", required=True, help="Signed receipt file")
    parser.add_argument("--server-id", required=True, help="Operator-pinned expected VPS UUID")
    args = parser.parse_args()
    try:
        raw = Path(args.receipt).read_bytes()
        outcome = import_with_pinned_identity(Database(), raw, args.server_id)
    except (ReceiptError, OSError, ValueError):
        parser.exit(1, "WNT receipt import rejected or failed\n")
    print(json.dumps(outcome, sort_keys=True))


if __name__ == "__main__":
    main()
