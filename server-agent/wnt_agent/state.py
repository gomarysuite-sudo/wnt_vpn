"""Secure local SQLite state file for previously signed peer-removal commands."""
import os
import stat
from pathlib import Path


class StateError(Exception):
    """Sanitized invalid or untrusted local state path."""


def secure_state_db(db_path, *, create=False):
    """Require operator-owned private directory and regular SQLite state file.

    POSIX local path only. Restrictive parent permissions prevent a
    less-privileged user swapping the file between lstat and sqlite3.connect.
    """
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "geteuid"):
        raise StateError("Secure state storage requires a POSIX host")
    path = Path(db_path)
    if not path.is_absolute():
        raise StateError("State database path must be absolute")
    try:
        folder = os.lstat(path.parent)
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
                or folder.st_mode & 0o077):
            raise StateError("State directory must be owned and private")
        try:
            meta = os.lstat(path)
        except FileNotFoundError:
            if not create:
                raise StateError("State database not found")
            # Create with mode 0600 independently of the caller's umask.
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            meta = os.lstat(path)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077):
            raise StateError("State file must be owned and private")
    except OSError:
        raise StateError("Unable to validate secure state storage") from None
    return path
