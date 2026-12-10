"""Experimental enrollment coordinator, not exposed to the desktop or CLI.

Requires an operator-approved controller origin, utility and private vault.
No tunnel operation, replacement key, or automatic registration retry.
"""
import hmac
import re

from .api import ApiError, identifier
from .key_vault import VaultError


class PeerEnrollment:
    def __init__(self, api, adapter, vault, approved_controller_id):
        if (not isinstance(approved_controller_id, str)
                or re.fullmatch(r"[a-f0-9]{64}", approved_controller_id) is None):
            raise ApiError("Approved controller identity required")
        self.api = api
        self.adapter = adapter
        self.vault = vault
        self.controller_id = approved_controller_id

    @staticmethod
    def _find(fetch, record_id):
        # Bound pagination. Do not silently use cached or unverified records.
        for offset in range(0, 100000 + 1, 50):
            rows, more = fetch(offset)
            for row in rows:
                if row["id"] == record_id:
                    return row
            if not more:
                break
        raise ApiError("Authorized record not found")

    def _authorize(self, account_id, device_id, server_id):
        account_id, device_id, server_id = map(
            identifier, (account_id, device_id, server_id))
        if not hmac.compare_digest(self.api.controller_identity(), self.controller_id):
            raise ApiError("Controller origin differs from approved identity")
        if self.api.me()["id"] != account_id:
            raise ApiError("Account identity changed")
        device = self._find(self.api.devices, device_id)
        server = self._find(self.api.servers, server_id)
        if device["platform"] != "windows" or device["enabled"] is not True:
            raise ApiError("Enabled Windows device required")
        if (server["enabled"] is not True
                or server["protocol"] not in ("wireguard", "amneziawg")):
            raise ApiError("Enabled WireGuard-compatible server required")
        return (self.controller_id, account_id, device_id, server_id)

    def prepare_new(self, account_id, device_id, server_id, *, confirmed=False):
        if confirmed is not True:
            raise ApiError("Explicit local key creation confirmation required")
        binding = self._authorize(account_id, device_id, server_id)
        if self.vault.has_record(*binding):
            raise VaultError("Key already exists; recover rather than replace")
        pair = self.adapter.generate()
        try:
            expected_public = pair.public_key
            self.vault.store(pair, *binding)
        finally:
            pair.discard()
        # Verify a readable, matching protected record before reporting success.
        recovered = self.vault.load(self.adapter, *binding)
        try:
            if not hmac.compare_digest(expected_public, recovered.public_key):
                raise VaultError("Stored public key mismatch")
            return {"public_key": recovered.public_key, "state": "locally_prepared"}
        finally:
            recovered.discard()

    def register_existing(self, account_id, device_id, server_id, *, confirmed=False):
        if confirmed is not True:
            raise ApiError("Explicit peer registration confirmation required")
        binding = self._authorize(account_id, device_id, server_id)
        pair = self.vault.load(self.adapter, *binding)
        try:
            public = pair.public_key
        finally:
            pair.discard()
        # Recheck account and authorization after recovery. Server RBAC remains
        # authoritative. Caller must serialize use of this API instance.
        if self._authorize(account_id, device_id, server_id) != binding:
            raise ApiError("Peer enrollment context changed")
        return self.api.request_peer_registration(
            device_id, server_id, public, confirmed=True)
