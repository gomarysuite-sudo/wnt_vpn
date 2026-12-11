"""Check native engine packaging only; this does not execute the engine."""
import sys
import zipfile
from pathlib import Path

apk = Path(sys.argv[1])
required = {"lib/arm64-v8a/libwg-go.so", "lib/x86_64/libwg-go.so"}
with zipfile.ZipFile(apk) as archive:
    for name in sorted(required):
        try:
            info = archive.getinfo(name)
            with archive.open(info) as binary:
                if info.file_size < 4096 or binary.read(4) != b"\x7fELF":
                    raise SystemExit("Invalid native engine ELF: " + name)
        except KeyError:
            raise SystemExit("Missing native engine: " + name) from None
print("WireGuard native engine packaging verified for arm64-v8a and x86_64")
