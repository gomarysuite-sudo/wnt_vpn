import ast
import base64
import hashlib
import importlib.util
import json
import shlex
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "docker-bootstrap-lab"
spec = importlib.util.spec_from_file_location("receiver", SOURCE / "receive-bootstrap.py")
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)
client_spec = importlib.util.spec_from_file_location('ssh_vm_lab', SOURCE / 'ssh_vm.py')
client = importlib.util.module_from_spec(client_spec)
client_spec.loader.exec_module(client)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.files = {name: (SOURCE / name).read_bytes() for name in receiver.NAMES}
        self.manifest = {name: hashlib.sha256(data).hexdigest()
                         for name, data in self.files.items()}
        self.envelope = {name: base64.b64encode(data).decode("ascii")
                         for name, data in self.files.items()}

    def encode(self, data):
        return json.dumps(data).encode("ascii")

    def test_administrator_command_contains_fixed_receiver_and_reviewed_digests(self):
        parts = shlex.split(client.command_for("admin"))
        self.assertEqual(parts[:6], ["sudo", "-n", "--", "/usr/bin/python3", "-I", "-c"])
        self.assertEqual(len(parts), 7)
        source = parts[6]
        compile(source, "<reviewed receiver>", "exec")
        calls = [node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "main"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].args, [])
        self.assertEqual(len(calls[0].keywords), 1)
        self.assertEqual(calls[0].keywords[0].arg, "embedded_manifest")
        self.assertEqual(ast.literal_eval(calls[0].keywords[0].value), self.manifest)
        self.assertEqual(client.command_for("seeded"), client.COMMAND)
        with self.assertRaises(ValueError):
            client.command_for("unknown")

    def test_exact_bundle(self):
        self.assertEqual(receiver.validated(self.encode(self.envelope), self.manifest), self.files)

    def test_altered_script(self):
        changed = dict(self.envelope)
        changed[receiver.NAMES[0]] = base64.b64encode(b"altered").decode("ascii")
        with self.assertRaises(ValueError):
            receiver.validated(self.encode(changed), self.manifest)

    def test_unexpected_and_duplicate_names(self):
        for changed in ({**self.envelope, "../escape": "YQ=="},
                        {receiver.NAMES[0]: self.envelope[receiver.NAMES[0]]}):
            with self.assertRaises(ValueError):
                receiver.validated(self.encode(changed), self.manifest)
        duplicate = self.encode(self.envelope)[:-1] + b', "' + receiver.NAMES[0].encode("ascii") + b'": "YQ=="}'
        with self.assertRaises(ValueError):
            receiver.validated(duplicate, self.manifest)

    def test_noncanonical_invalid_and_oversized_input(self):
        for payload in (b"", b"x" * (receiver.MAX_PAYLOAD + 1), b"[]", b"\xff",
                        self.encode({**self.envelope, receiver.NAMES[0]: "YQ==\n"}),
                        self.encode({**self.envelope, receiver.NAMES[0]: 12})):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValueError):
                    receiver.validated(payload, self.manifest)

    def test_manifest_not_supplied_by_sender(self):
        with self.assertRaises(ValueError):
            receiver.validated(self.encode(self.envelope), {})
        changed = dict(self.manifest)
        changed[receiver.NAMES[1]] = "0" * 64
        with self.assertRaises(ValueError):
            receiver.validated(self.encode(self.envelope), changed)


if __name__ == "__main__":
    unittest.main()
