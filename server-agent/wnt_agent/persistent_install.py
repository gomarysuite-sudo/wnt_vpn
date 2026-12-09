"""Guarded, explicit installation of a reviewed VPN config candidate.

This is a LOCAL TEST utility, not a production service. It never restarts,
stops or configures a running tunnel and makes no permanent-revocation claim.
"""
import contextlib
import fcntl
import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path

from .core import AgentError
from .persistent_plan import (
    PlanError, _check_server, _private_file, _read_private_config,
    confirmed_removals, render_removed_peers,
)
from .receipt import write_new_receipt


SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _validate_backup_target(path, *existing_paths):
    path = Path(path)
    if not path.is_absolute():
        raise PlanError("Backup path must be absolute")
    if os.path.abspath(str(path)) in {os.path.abspath(str(p)) for p in existing_paths}:
        raise PlanError("Backup must be a new independent file")
    try:
        folder = os.lstat(path.parent)
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
                or folder.st_mode & 0o077):
            raise PlanError("Backup directory must be owner-private")
        if os.path.lexists(path):
            raise PlanError("Backup already exists; refusing overwrite")
    except OSError:
        raise PlanError("Unable to validate protected backup directory") from None
    return path


@contextlib.contextmanager
def _local_install_lock(active, interface):
    """Serialize THIS installer across file inode replacements.

    Other privileged config managers must be stopped independently.
    Never misreport errors raised *inside* the protected install as
    lock-acquisition failures.
    """
    folder = Path(active).parent
    lock_path = folder / ("." + interface + ".wnt-install.lock")
    try:
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise PlanError("Unable to open local install lock") from None
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077 or meta.st_nlink != 1):
            raise PlanError("Local install lock is not trusted")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PlanError("Another local config installer holds the lock") from None
        except OSError:
            raise PlanError("Unable to acquire local install lock") from None
        yield
    finally:
        os.close(fd)


def _fsync_directory(path):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def guarded_install_candidate(state_db, local_policy, server_id,
                              active_config_path, candidate_path, backup_path,
                              expected_original_sha256, expected_candidate_sha256,
                              *, execute=False):
    """Install only the EXACT candidate rebuilt from the signed-removal ledger.

    A required pair of SHA256 hashes binds operator review to input and output.
    The original bytes are backed up (0600, O_EXCL + fsync) before atomic
    replacement. There is NO tunnel restart or live peer operation.
    """
    interface = _check_server(server_id, local_policy)
    if type(execute) is not bool:
        raise PlanError("Invalid installer execution mode")
    if (not isinstance(expected_original_sha256, str) or
            not SHA256.fullmatch(expected_original_sha256) or
            not isinstance(expected_candidate_sha256, str) or
            not SHA256.fullmatch(expected_candidate_sha256)):
        raise PlanError("Exact reviewed SHA256 values are required")

    active = _private_file(active_config_path, expected_name=interface.interface + ".conf")
    candidate = _private_file(candidate_path)
    if os.path.abspath(str(active)) == os.path.abspath(str(candidate)):
        raise PlanError("Candidate must not be the active VPN config")
    backup = _validate_backup_target(backup_path, active, candidate)
    keys = confirmed_removals(state_db, local_policy, server_id)

    original_bytes = _read_private_config(active)
    candidate_bytes = _read_private_config(candidate)
    if (_digest(original_bytes) != expected_original_sha256 or
            _digest(candidate_bytes) != expected_candidate_sha256):
        raise PlanError("Reviewed VPN config checksums do not match")
    expected_bytes, count = render_removed_peers(original_bytes, keys)
    if count < 1 or candidate_bytes != expected_bytes:
        raise PlanError("Candidate is not exactly the signed-removal-only transform")
    summary = {
        "server_id": server_id,
        "interface": interface.interface,
        "removed_peer_sections": count,
        "original_sha256": expected_original_sha256,
        "candidate_sha256": expected_candidate_sha256,
    }
    if not execute:
        return {**summary, "status": "validated_only_config_unchanged",
                "active_config_unchanged": True, "backup_created": False}

    temp_path = None
    try:
        with _local_install_lock(active, interface.interface):
            # Reject drift since the candidate was reviewed. A privileged
            # external writer can ignore this lock: production still needs
            # orchestration and service-specific locking.
            if _read_private_config(active) != original_bytes:
                raise PlanError("Active VPN configuration changed after review")
            _validate_backup_target(backup, active, candidate)
            write_new_receipt(backup, original_bytes)
            _fsync_directory(backup.parent)

            fd, temp_path = tempfile.mkstemp(
                prefix=".wnt-" + interface.interface + "-",
                suffix=".conf.tmp", dir=str(active.parent))
            try:
                with os.fdopen(fd, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(candidate_bytes)
                    stream.flush()
                    os.fsync(stream.fileno())
            except OSError:
                raise PlanError("Failed to prepare atomic VPN config update") from None

            # Validate just before replace; all WNT installers share the
            # per-interface lock. Outside privileged config managers must
            # still be explicitly quiesced by the operator.
            if _read_private_config(active) != original_bytes:
                raise PlanError("Active VPN configuration changed before install")
            os.replace(temp_path, active)
            temp_path = None
            _fsync_directory(active.parent)
            if _digest(_read_private_config(active)) != expected_candidate_sha256:
                raise PlanError("Disk update requires operator verification")
    except AgentError:
        raise
    except OSError:
        raise PlanError("Protected disk installation failed; inspect retained backup") from None
    finally:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass

    return {**summary, "status": "disk_config_updated_service_not_restarted",
            "active_config_unchanged": False, "backup_created": True}
