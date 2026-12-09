"""Inspect interrupted LAB config installation, never change disk or tunnel."""
import argparse
import json

from .core import AgentError
from .cycle_cli import read_local_policy
from .persistent_install_cli import _lab_scope
from .persistent_recovery import assess_install


def main():
    parser = argparse.ArgumentParser(description="WNT LAB recovery assessment (read-only)")
    for name in ("sandbox-root", "policy", "server-id", "state-db", "config",
                 "backup", "original-sha256", "candidate-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        _lab_scope(args.sandbox_root, args.policy, args.state_db,
                   args.config, args.backup)
        result = assess_install(
            args.state_db, read_local_policy(args.policy), args.server_id,
            args.config, args.backup, args.original_sha256, args.candidate_sha256)
    except (AgentError, OSError):
        parser.exit(1, "WNT lab recovery assessment failed; manual review required\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
