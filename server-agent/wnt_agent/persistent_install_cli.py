"""Explicit local LAB-only installer for reviewed persistent VPN config candidates.

No service restart, no live wg/awg call, no automatic deployment.
"""
import argparse
import json
import os
import stat
from pathlib import Path

from .core import AgentError
from .cycle_cli import read_local_policy
from .persistent_install import guarded_install_candidate
from .persistent_plan import PlanError


def _lab_scope(rootname, *files):
    """CLI deliberately refuses /etc and production config directories."""
    root = Path(rootname)
    if not root.is_absolute():
        raise PlanError("Lab sandbox path must be absolute")
    try:
        private = os.lstat(root)
        resolved = root.resolve(strict=True)
        allowed = Path("/tmp").resolve(strict=True)
        if (not stat.S_ISDIR(private.st_mode) or
                private.st_uid != os.geteuid() or
                private.st_mode & 0o077 or
                not resolved.is_relative_to(allowed) or resolved == allowed):
            raise PlanError("Only owner-private /tmp test sandboxes are supported")
        for value in files:
            if not Path(value).is_absolute():
                raise PlanError("Lab paths must be absolute")
            candidate = Path(value).resolve(strict=False)
            if not candidate.is_relative_to(resolved):
                raise PlanError("All lab paths must remain inside private sandbox")
    except OSError:
        raise PlanError("Invalid local test sandbox") from None


def main():
    parser = argparse.ArgumentParser(
        description="WNT guarded persistent VPN config install (LAB COPY ONLY)")
    parser.add_argument("--sandbox-root", required=True,
                        help="Owner-private test directory under /tmp; never /etc")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--server-id", required=True)
    parser.add_argument("--state-db", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--backup", required=True,
                        help="New owner-only backup filename; must not exist")
    parser.add_argument("--original-sha256", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--apply", action="store_true",
                        help="Replace LAB COPY, not production config; default dry-run")
    parser.add_argument("--i-understand-lab-only", action="store_true",
                        help="Required for any local test config replacement")
    args = parser.parse_args()
    if args.apply:
        if not args.i_understand_lab_only:
            parser.error("--apply requires explicit --i-understand-lab-only")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            parser.error("--apply requires privileged local Linux invocation")
    elif args.i_understand_lab_only:
        parser.error("Do not provide apply approval without --apply")
    try:
        _lab_scope(args.sandbox_root, args.policy, args.state_db,
                   args.config, args.candidate, args.backup)
        policy = read_local_policy(args.policy)
        outcome = guarded_install_candidate(
            args.state_db, policy, args.server_id, args.config, args.candidate,
            args.backup, args.original_sha256, args.candidate_sha256,
            execute=args.apply)
    except (PlanError, AgentError, OSError):
        # May contain raw private/preshared keys: log ONLY a generic status.
        parser.exit(1, "WNT local lab install rejected or failed; inspect local backup\n")
    print(json.dumps(outcome, sort_keys=True))


if __name__ == "__main__":
    main()
