"""Local/offline signing utility. It never submits jobs or calls VPN nodes."""
import argparse
import os

from .agent_export import ExportError, read_private_key, sign_pending_removal, write_new_job
from .db import Database


def main():
    parser = argparse.ArgumentParser(description="WNT offline peer-removal signing")
    parser.add_argument("--intent-id", required=True, help="UUID of a pending remove intent")
    parser.add_argument("--signing-key", required=True, help="Absolute path of protected Ed25519 PEM")
    parser.add_argument("--output", required=True, help="New job filename in owner-only directory")
    parser.add_argument("--ttl", type=int, default=120, help="Expiry in seconds (1..300)")
    args = parser.parse_args()
    try:
        # Requires a local trusted operator with DB and key access.
        db = Database()
        signed = sign_pending_removal(
            db, args.intent_id, read_private_key(args.signing_key), ttl=args.ttl
        )
        write_new_job(args.output, signed)
        print("Signed removal job created; delivery and actual revocation are unverified")
    except (ExportError, KeyError, ValueError):
        parser.exit(1, "WNT signer: request rejected or failed\n")


if __name__ == "__main__":
    main()
