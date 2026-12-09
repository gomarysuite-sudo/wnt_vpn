"""Offline local-only WNT peer removal. Does not expose a network listener."""
import argparse
import json
import os
from pathlib import Path

from .core import AgentError, apply_removal, load_policy, verify_job
from .receipt import read_private_key, sign_live_removal_receipt, write_new_receipt


def main():
    parser = argparse.ArgumentParser(description="WNT signed peer removal (local prototype)")
    parser.add_argument("--policy", required=True, help="Root-provisioned JSON server-interface map")
    parser.add_argument("--trusted-public-key", required=True, help="Pinned Ed25519 controller PEM key")
    parser.add_argument("--job", required=True, help="Short-lived signed JSON command")
    parser.add_argument("--state-db", required=True, help="Absolute path under pre-created secure directory")
    parser.add_argument("--apply", action="store_true", help="Perform live interface removal (default: validate only)")
    parser.add_argument("--receipt-key", help="Agent-owned Ed25519 private PEM; requires --apply and --receipt-output")
    parser.add_argument("--receipt-output", help="New owner-only receipt file; requires --apply and --receipt-key")
    args = parser.parse_args()
    if bool(args.receipt_key) != bool(args.receipt_output):
        parser.error("Provide both --receipt-key and --receipt-output")
    if args.receipt_key and not args.apply:
        parser.error("Dry-run cannot issue an execution receipt")
    if args.apply and (not hasattr(os, "geteuid") or os.geteuid() != 0):
        parser.error("--apply requires privileged local invocation on Linux")
    try:
        policy = load_policy(Path(args.policy).read_bytes())
        key = Path(args.trusted_public_key).read_bytes()
        job = verify_job(Path(args.job).read_bytes(), key)
        result = apply_removal(job, policy, args.state_db, execute=args.apply)
        if args.receipt_key:
            receipt = sign_live_removal_receipt(job, result, read_private_key(args.receipt_key))
            write_new_receipt(args.receipt_output, receipt)
    except (AgentError, OSError):
        # Never print job bytes, public key, subprocess stderr, or private credentials.
        parser.exit(1, "WNT agent: operation rejected or failed\n")
    if args.receipt_key:
        result["receipt"] = "signed_locally_not_delivered"
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
