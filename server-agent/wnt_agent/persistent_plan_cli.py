"""Manual, candidate-only persistent WG/AWG peer config reconciliation."""
import argparse
import json

from .core import AgentError
from .cycle_cli import read_local_policy
from .persistent_plan import PlanError, stage_persistent_candidate


def main():
    parser = argparse.ArgumentParser(
        description="WNT: stage a reviewable VPN config candidate; NEVER install")
    parser.add_argument("--policy", required=True, help="Trusted local UUID-to-interface policy")
    parser.add_argument("--server-id", required=True, help="Exact authorized VPN node UUID")
    parser.add_argument("--state-db", required=True, help="Owner-private signed removal ledger")
    parser.add_argument("--config", required=True, help="Existing owner-private awg0.conf/wg0.conf")
    parser.add_argument("--candidate", required=True,
                        help="New owner-private output file; never overwritten")
    args = parser.parse_args()
    try:
        local_policy = read_local_policy(args.policy)
        result = stage_persistent_candidate(
            args.state_db, local_policy, args.server_id,
            args.config, args.candidate)
    except (PlanError, AgentError, OSError):
        # Do not log file bodies, interface PrivateKey, PresharedKey, or peer keys.
        parser.exit(1, "WNT persistent config planning rejected or failed\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
