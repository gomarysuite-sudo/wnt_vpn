"""Disposable CI smoke test of the verified upstream wg.exe and native DPAPI."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from wnt_user.key_adapter import WireGuardKeyAdapter
from wnt_user.key_vault import KeyVault


def check(executable, digest, directory):
    if os.name != "nt":
        raise RuntimeError("Native Windows runner required")
    adapter = WireGuardKeyAdapter(executable, digest)
    vault = KeyVault.open_private(directory, create=True)
    identity = (hashlib.sha256(b"https://controller.example.org").hexdigest(),
                *(str(uuid4()) for _ in range(3)))
    first = adapter.generate()
    try:
        private = base64.b64decode(first._private, validate=True)
        expected = X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if base64.b64decode(first.public_key, validate=True) != expected:
            raise RuntimeError("Upstream public key derivation mismatch")
        if vault.store(first, *identity) != first.public_key:
            raise RuntimeError("Protected record mismatch")
        recovered = KeyVault.open_private(directory).load(adapter, *identity)
        try:
            if recovered.public_key != first.public_key or recovered._private != first._private:
                raise RuntimeError("Recovered key mismatch")
        finally:
            recovered.discard()
        second = adapter.generate()
        try:
            if second.public_key == first.public_key:
                raise RuntimeError("Repeated disposable public key")
        finally:
            second.discard()
    finally:
        first.discard()
    print("Native wg.exe key derivation, private Windows vault and DPAPI recovery verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--vault", required=True, type=Path)
    args = parser.parse_args()
    # Do not expose exception details or key bytes in CI.
    try:
        check(args.exe, args.sha256, args.vault)
    except Exception:
        raise SystemExit("Native Windows key utility smoke test failed") from None
