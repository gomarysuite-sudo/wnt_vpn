"""Read-only inventory audit for the public Amnezia baseline.

No Conan recipe execution, package downloads, credentials, or builds.
"""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess


class AuditError(Exception):
    pass


def git(root, *args):
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args], check=True,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        raise AuditError("Git inventory command failed: " + args[0]) from None


def declared_requirements(source):
    tree = ast.parse(source)
    values = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self" and node.func.attr == "requires"):
            if (not node.args or not isinstance(node.args[0], ast.Constant)
                    or not isinstance(node.args[0].value, str)):
                raise AuditError("Unexpected dynamic Conan requirement")
            values.append(node.args[0].value)
    return sorted(values)


def checked_submodules(status, expected):
    found = {}
    for line in status.splitlines():
        # '-' uninitialized, '+' revision differs, 'U' merge conflict.
        match = re.fullmatch(r" ([0-9a-f]{40}) ([^\s]+)(?: \(.*\))?", line)
        if not match:
            raise AuditError("Uninitialized or mismatched recursive submodule")
        sha, path = match.groups()
        if path in found:
            raise AuditError("Duplicate submodule path")
        found[path] = sha
    for path, sha in expected.items():
        if found.get(path) != sha:
            raise AuditError("Submodule pin mismatch: " + path)
    for path in found:
        if path not in expected and not any(path.startswith(p + "/") for p in expected):
            raise AuditError("Unexpected top-level submodule: " + path)
    return len(found)


def audit(root, manifest):
    if git(root, "rev-parse", "HEAD").strip() != manifest["revision"]:
        raise AuditError("Upstream revision differs from approved baseline")
    count = checked_submodules(git(root, "submodule", "status", "--recursive"),
                               manifest["submodules"])
    requirements = declared_requirements((root / "conanfile.py").read_text(encoding="utf-8"))
    if requirements != sorted(manifest["conan_requirements"]):
        raise AuditError("Declared Conan dependencies changed")
    cmake = (root / "CMakeLists.txt").read_text(encoding="utf-8")
    if 'set(AMNEZIAVPN_VERSION ' + manifest["version"] + ' CACHE STRING' not in cmake:
        raise AuditError("Declared Amnezia version changed")
    bootstrap = (root / "cmake/recipes_bootstrap.cmake").read_text(encoding="utf-8")
    if manifest["conan_remote"] not in bootstrap:
        raise AuditError("Declared package remote changed")
    print("Source revision:", manifest["revision"])
    print("Initialized pinned submodules (including nested):", count)
    print("Declared direct Conan requirements:", len(requirements))
    print("SOURCE INVENTORY ONLY: dependency binaries and builds not verified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    manifest = json.loads(Path(__file__).with_name("amnezia.json").read_text(encoding="utf-8"))
    try:
        audit(args.checkout, manifest)
    except (AuditError, OSError, SyntaxError) as exc:
        parser.exit(1, str(exc) + "\n")


if __name__ == "__main__":
    main()
