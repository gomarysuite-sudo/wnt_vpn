"""Submit a pre-existing, signed VPS live-operation receipt over mTLS.

No automatic VPN execution, no key generation, no background scheduler.
"""
import argparse
import json

from .upload import UploadError, upload_signed_receipt


def main():
    parser = argparse.ArgumentParser(description="WNT manual signed receipt upload (test only)")
    parser.add_argument("--controller", required=True, help="HTTPS origin; no path or credentials")
    parser.add_argument("--server-id", required=True, help="Exact VPS UUID")
    parser.add_argument("--ca-cert", required=True, help="Pinned private CA certificate")
    parser.add_argument("--client-cert", required=True, help="Per-VPS TLS client certificate")
    parser.add_argument("--client-key", required=True, help="Owner-only client TLS private key")
    parser.add_argument("--receipt", required=True, help="Previously signed owner-only receipt")
    args = parser.parse_args()
    try:
        result = upload_signed_receipt(
            args.controller, args.server_id, args.ca_cert, args.client_cert,
            args.client_key, args.receipt,
        )
    except UploadError:
        parser.exit(1, "WNT receipt upload rejected or unavailable\n")
    # Local-only reporting, no peer key or raw receipt content.
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
