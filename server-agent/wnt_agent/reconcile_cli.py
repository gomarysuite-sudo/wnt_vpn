"""Manual operator re-check of previously signed peer removals."""
import argparse
import json
import os
from pathlib import Path

from .core import AgentError, load_policy
from .reconcile import reconcile_local_removals


def main():
    parser = argparse.ArgumentParser(description="WNT local removed-peer reconciliation")
    parser.add_argument("--policy", required=True, help="Local root-managed VPS map")
    parser.add_argument("--state-db", required=True, help="Private SQLite removal ledger")
    parser.add_argument("--apply", action="store_true", help="Remove restored peers; default is dry run")
    args = parser.parse_args()
    if args.apply and (not hasattr(os, "geteuid") or os.geteuid() != 0):
        parser.error("--apply requires privileged local invocation on Linux")
    try:
        policy = load_policy(Path(args.policy).read_bytes())
        outcome = reconcile_local_removals(args.state_db, policy, execute=args.apply)
    except (AgentError, OSError):
        parser.exit(1, "WNT local reconciliation rejected or failed\n")
    print(json.dumps(outcome, sort_keys=True))


if __name__ == "__main__":
    main()
