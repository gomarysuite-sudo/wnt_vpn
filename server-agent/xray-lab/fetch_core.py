"""Verify the exact upstream archive before extracting the Linux amd64 core."""
import hashlib
import os
from pathlib import Path
import stat
import sys
import zipfile

VERSION = "26.10.31"
ARCHIVE_SIZE = 16692690
ARCHIVE_SHA256 = "e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214"
MAX_CORE_SIZE = 100 * 1024 * 1024


def extract(archive, output):
    if (archive.is_symlink() or not archive.is_file()
            or archive.stat().st_size != ARCHIVE_SIZE):
        raise RuntimeError("Unexpected Xray archive size or type")
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise RuntimeError("Xray archive digest mismatch")
    with zipfile.ZipFile(archive) as package:
        members = [item for item in package.infolist() if item.filename == "xray"]
        if len(members) != 1:
            raise RuntimeError("Unexpected Xray archive contents")
        item = members[0]
        if (item.is_dir() or stat.S_ISLNK(item.external_attr >> 16)
                or not 1 <= item.file_size <= MAX_CORE_SIZE):
            raise RuntimeError("Unexpected Xray executable")
        data = package.read(item)
        # 64-bit little-endian ELF, x86-64 architecture.
        if (len(data) != item.file_size or data[:6] != b"\x7fELF\x02\x01"
                or data[18:20] != b"\x3e\x00"):
            raise RuntimeError("Unexpected Xray executable format")
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    print("Verified pinned Xray", VERSION, "archive and executable format")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Expected archive and new output path")
    extract(Path(sys.argv[1]), Path(sys.argv[2]))
