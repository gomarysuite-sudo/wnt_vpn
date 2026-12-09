"""Opt-in loopback-only mTLS development server; no public network binding."""
import argparse
import os
import stat
from pathlib import Path

from .db import Database
from .staged_dispatch import (
    DispatchError, LoopbackMTLSDispatcher, StagedJobDispatcher,
    _protected_directory, load_node_fingerprints,
)


def protected_file(path):
    if not hasattr(os, "O_NOFOLLOW"):
        raise DispatchError("POSIX protected staging required")
    name = Path(path)
    if not name.is_absolute():
        raise DispatchError("Absolute protected file required")
    _protected_directory(name.parent)
    try:
        item = os.lstat(name)
        if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                or item.st_mode & 0o077 or not 1 <= item.st_size <= 16384):
            raise DispatchError("Unsafe protected file")
    except OSError:
        raise DispatchError("Protected file unavailable") from None
    return str(name)


def read_protected(path):
    filename = protected_file(path)
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            return os.read(fd, 16385)
        finally:
            os.close(fd)
    except OSError:
        raise DispatchError("Protected file unavailable") from None


def main():
    parser = argparse.ArgumentParser(description="WNT TEST-ONLY loopback mTLS dispatcher")
    parser.add_argument("--i-understand-test-only", action="store_true",
                        help="Required; no production deployment or public listeners")
    parser.add_argument("--stage-dir", required=True, help="Owner-only local signed job folder")
    parser.add_argument("--policy", required=True, help="Owner-only node UUID to mTLS cert fingerprint JSON")
    parser.add_argument("--controller-public-key", required=True,
                        help="Owner-only controller Ed25519 PUBLIC key file")
    parser.add_argument("--ca-cert", required=True, help="Private pinned client certificate CA")
    parser.add_argument("--server-cert", required=True, help="localhost SAN server TLS cert")
    parser.add_argument("--server-key", required=True, help="Owner-only TLS private key file")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    if not args.i_understand_test_only:
        parser.error("Explicit --i-understand-test-only is required")
    try:
        policy = load_node_fingerprints(read_protected(args.policy))
        verifier = read_protected(args.controller_public_key)
        backend = StagedJobDispatcher(Database(), args.stage_dir, policy, verifier)
        server = LoopbackMTLSDispatcher(
            backend, protected_file(args.ca_cert), protected_file(args.server_cert),
            protected_file(args.server_key), port=args.port)
    except (DispatchError, OSError, ValueError):
        parser.exit(1, "WNT test dispatcher configuration rejected\n")
    print("TEST ONLY: listening on https://127.0.0.1:" + str(server.server_port), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
