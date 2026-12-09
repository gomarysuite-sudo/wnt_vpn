"""Manual outbound mTLS fetch and save of one signed job. Never applies it."""
import argparse
from pathlib import Path

from .core import AgentError
from .pull import PullError, fetch_verified_job, read_pinned_controller_key, write_fetched_job


def main():
    parser = argparse.ArgumentParser(description="WNT pull one signed removal job (test-only)")
    parser.add_argument("--controller", required=True, help="HTTPS origin; no path or query")
    parser.add_argument("--server-id", required=True, help="Expected VPS UUID")
    parser.add_argument("--ca-cert", required=True, help="Pinned private CA certificate file")
    parser.add_argument("--client-cert", required=True, help="Agent mTLS certificate file")
    parser.add_argument("--client-key", required=True, help="Agent mTLS private key file")
    parser.add_argument("--controller-signing-key", required=True,
                        help="Controller ED25519 PUBLIC key file")
    parser.add_argument("--output", required=True,
                        help="New owner-only local file; never overwritten")
    args = parser.parse_args()
    try:
        # The signing key is public, but must be provisioned from a trusted source.
        pinned_public = read_pinned_controller_key(args.controller_signing_key)
        result = fetch_verified_job(
            args.controller, args.server_id, args.ca_cert, args.client_cert,
            args.client_key, pinned_public,
        )
        saved = write_fetched_job(args.output, result)
    except (PullError, AgentError, OSError, ValueError):
        parser.exit(1, "WNT pull rejected or unavailable\n")
    print("Signed job saved for separate verification and operator apply" if saved
          else "No signed job available")


if __name__ == "__main__":
    main()
