"""LAB-ONLY prestart snapshot audit; never starts or restarts VPN."""
import argparse
import json

from .core import AgentError
from .cycle_cli import read_local_policy
from .persistent_install_cli import _lab_scope
from .persistent_plan import PlanError
from .startup_gate import check_prestart_snapshot


def main():
    parser = argparse.ArgumentParser(
        description="WNT prestart snapshot audit (owner-private /tmp LAB COPY only)")
    parser.add_argument("--sandbox-root", required=True,
                        help="Owner-private test directory under /tmp")
    parser.add_argument("--policy", required=True,
                        help="Private approved node/interface policy JSON")
    parser.add_argument("--state-db", required=True,
                        help="Private, already-applied signed removal ledger")
    parser.add_argument("--server-id", required=True)
    parser.add_argument("--config", required=True,
                        help="Existing owner-private interface.conf COPY")
    parser.add_argument("--expected-sha256", required=True,
                        help="Checksum of operator-reviewed persistent config")
    args = parser.parse_args()
    try:
        # CLI deliberately cannot point at a real /etc VPN config, and there
        # is no flag that enables service start, disk edit, or shell calls.
        _lab_scope(args.sandbox_root, args.policy, args.state_db, args.config)
        policy = read_local_policy(args.policy)
        summary = check_prestart_snapshot(
            args.state_db, policy, args.server_id, args.config,
            args.expected_sha256)
    except (AgentError, PlanError, OSError):
        # No private keys, removed public keys, or file contents in messages.
        parser.exit(1, "WNT lab prestart check refused; VPN was not started\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
