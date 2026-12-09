"""Manual one-shot signed removal test. Never a production daemon."""
import argparse
import json
import os
import stat

from .core import AgentError, load_policy
from .cycle import CycleError, run_once
from .pull import PullError, _safe_file, read_pinned_controller_key
from .receipt import read_private_key


def read_local_policy(path):
    """Read an owner-protected policy without following a swapped symlink."""
    protected = _safe_file(path, private=True)
    try:
        fd = os.open(protected, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise CycleError("Local policy unavailable") from None
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077 or meta.st_size > 16384):
            raise CycleError("Unsafe local policy file")
        data = os.read(fd, 16385)
    except OSError:
        raise CycleError("Cannot securely read local policy") from None
    finally:
        os.close(fd)
    return load_policy(data)


def main():
    parser = argparse.ArgumentParser(description="WNT loopback-only reconciliation test")
    parser.add_argument("--controller", required=True, help="Local HTTPS controller origin")
    parser.add_argument("--server-id", required=True, help="Expected VPS UUID")
    parser.add_argument("--ca-cert", required=True, help="Pinned test mTLS CA")
    parser.add_argument("--client-cert", required=True, help="Node TLS certificate")
    parser.add_argument("--client-key", required=True, help="Owner-only node TLS key")
    parser.add_argument("--controller-signing-key", required=True,
                        help="Owner-protected controller Ed25519 public key file")
    parser.add_argument("--policy", required=True, help="Owner-protected local VPN interface policy")
    parser.add_argument("--state-db", required=True, help="Owner-only local removal ledger")
    parser.add_argument("--node-receipt-key", help="Owner-only node Ed25519 private key")
    parser.add_argument("--receipt-output", help="New owner-only receipt filename")
    parser.add_argument("--apply", action="store_true", help="Perform signed live removal on TEST interface")
    parser.add_argument("--i-understand-test-only", action="store_true",
                        help="Explicit consent to apply on a disposable LOCAL test environment")
    args = parser.parse_args()
    if args.apply:
        if not args.i_understand_test_only:
            parser.error("--apply requires explicit --i-understand-test-only")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            parser.error("--apply requires privileged local invocation on Linux")
        if not args.node_receipt_key or not args.receipt_output:
            parser.error("--apply needs --node-receipt-key and --receipt-output")
    elif args.node_receipt_key or args.receipt_output or args.i_understand_test_only:
        parser.error("Dry-run does not accept execution credentials or output")

    try:
        # The controller key and policy files must have trusted local provenance.
        pub = read_pinned_controller_key(args.controller_signing_key)
        policy = read_local_policy(args.policy)
        signer = read_private_key(args.node_receipt_key) if args.apply else None
        result = run_once(
            args.controller, args.server_id, args.ca_cert, args.client_cert,
            args.client_key, pub, policy, args.state_db,
            execute=args.apply, acknowledge_test_only=args.i_understand_test_only,
            node_private_pem=signer, receipt_output=args.receipt_output)
    except (CycleError, AgentError, PullError, OSError):
        # Do not log public peer keys, private files, URLs, or signed messages.
        parser.exit(1, "WNT local test reconciliation rejected or incomplete\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
