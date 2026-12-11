import json
import re
import sys
from pathlib import Path

if len(sys.argv) != 3 or not re.fullmatch(r"[a-f0-9]{32}", sys.argv[2]):
    raise SystemExit("Expected private seed directory and run nonce")
folder = Path(sys.argv[1])
nonce = sys.argv[2]
source = Path(__file__).resolve().parent
config = {
    "ssh_pwauth": False,
    "disable_root": True,
    "users": [],
    "package_update": False,
    "package_upgrade": False,
    "write_files": [
        {"path": "/etc/wnt-docker-bootstrap-lab", "permissions": "0600",
         "content": "disposable-cloud-vm-v1\n"},
        *[{"path": "/usr/local/lib/wnt-docker-lab/" + name,
           "permissions": "0700", "content": (source / name).read_text()}
          for name in ("install-docker.sh", "verify-guest.sh")],
    ],
    "runcmd": [["/bin/sh", "/usr/local/lib/wnt-docker-lab/verify-guest.sh", nonce]],
}
(folder / "user-data").write_text("#cloud-config\n" + json.dumps(config) + "\n")
(folder / "meta-data").write_text("instance-id: wnt-" + nonce + "\nlocal-hostname: wnt-docker-lab\n")
