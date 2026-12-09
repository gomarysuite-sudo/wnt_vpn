"""Offline local-only WNT peer removal. Does not expose a network listener."""
import argparse
import json
import os
from pathlib import Path

from .core import AgentError, apply_removal, load_policy, verify_job


def main():
    parser = argparse.ArgumentParser(description="WNT signed peer removal (local prototype)")
    parser.add_argument("--policy", required=True, help="Root-provisioned JSON server-interface map")
    parser.add_argument("--trusted-public-key", required=True, help="Pinned Ed25519 controller PEM key")
    parser.add_argument("--job", required=True, help="Short-lived signed JSON command")
    parser.add_argument("--state-db", required=True, help="Absolute path under pre-created secure directory")
    parser.add_argument("--apply", action="store_true", help="Perform live interface removal (default: validate only)")
    args = parser.parse_args()
    if args.apply and (not hasattr(os, "geteuid") or os.geteuid() != 0):
        parser.error("--apply requires privileged local invocation on Linux")
    try:
        policy = load_policy(Path(args.policy).read_bytes())
        key = Path(args.trusted_public_key).read_bytes()
        job = verify_job(Path(args.job).read_bytes(), key)
        result = apply_removal(job, policy, args.state_db, execute=args.apply)
    except (AgentError, OSError):
        # Never print job bytes, public key, subprocess stderr, or private credentials.
        parser.exit(1, "WNT agent: operation rejected or failed\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
