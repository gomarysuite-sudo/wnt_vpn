"""Read-only assessment of a reviewed LAB config install after interruption.

Never restore a revoked peer or restart a tunnel. Hashes describe disk bytes,
not whether a prior fsync completed or what the kernel currently permits.
"""
import os

from .persistent_install import SHA256, _digest
from .persistent_plan import (
    PlanError, _check_server, _private_file, _read_private_config,
    confirmed_removals, render_removed_peers,
)


def assess_install(state_db, local_policy, server_id, active_path, backup_path,
                   original_sha256, candidate_sha256):
    interface = _check_server(server_id, local_policy)
    if any(not isinstance(value, str) or not SHA256.fullmatch(value)
           for value in (original_sha256, candidate_sha256)):
        raise PlanError("Exact reviewed SHA256 values are required")
    if original_sha256 == candidate_sha256:
        raise PlanError("Reviewed hashes must differ")
    active = _private_file(active_path, expected_name=interface.interface + ".conf")
    backup = _private_file(backup_path)
    if os.path.abspath(str(active)) == os.path.abspath(str(backup)):
        raise PlanError("Backup must be an independent file")
    original = _read_private_config(backup)
    if _digest(original) != original_sha256:
        raise PlanError("Backup does not match reviewed original")
    keys = confirmed_removals(state_db, local_policy, server_id)
    candidate, removed = render_removed_peers(original, keys)
    if not removed or _digest(candidate) != candidate_sha256:
        raise PlanError("Reviewed candidate does not match current removal ledger")
    current = _digest(_read_private_config(active))
    if current == original_sha256:
        status = "original_present_review_required"
    elif current == candidate_sha256:
        status = "candidate_present_durability_unverified"
    else:
        status = "unexpected_config_manual_review"
    return {
        "server_id": server_id,
        "interface": interface.interface,
        "status": status,
        "backup_verified": True,
        "configuration_modified": False,
        "live_state_verified": False,
        "durability_verified": False,
    }
