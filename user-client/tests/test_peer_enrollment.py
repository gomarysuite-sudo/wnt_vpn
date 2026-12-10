import base64
import unittest
from unittest.mock import Mock
from uuid import uuid4

from wnt_user.api import ApiError, UserApi
from wnt_user.key_adapter import EphemeralKeyPair
from wnt_user.key_vault import VaultError
from wnt_user.peer_enrollment import PeerEnrollment


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.account, self.device, self.server = (str(uuid4()) for _ in range(3))
        self.ids = (self.account, self.device, self.server)
        self.controller = UserApi("https://controller.example.org").controller_identity()
        self.api, self.adapter, self.vault = Mock(), Mock(), Mock()
        self.api.controller_identity.return_value = self.controller
        self.api.me.return_value = {"id": self.account}
        self.api.devices.return_value = ([{"id": self.device, "enabled": True,
                                           "platform": "windows"}], False)
        self.api.servers.return_value = ([{"id": self.server, "enabled": True,
                                           "protocol": "wireguard"}], False)
        self.private = base64.b64encode(bytes(range(1, 33)))
        self.public = base64.b64encode(bytes(range(33, 65)))
        self.adapter.generate.side_effect = self.pair
        self.vault.has_record.return_value = False
        self.vault.load.side_effect = lambda *args: self.pair()
        self.enrollment = PeerEnrollment(self.api, self.adapter, self.vault, self.controller)
        self.binding = (self.controller, *self.ids)

    def pair(self):
        return EphemeralKeyPair(self.private, self.public)

    def test_preparation_does_not_contact_registration(self):
        prepared = self.enrollment.prepare_new(*self.ids, confirmed=True)
        self.assertEqual(prepared, {"public_key": self.public.decode(),
                                    "state": "locally_prepared"})
        self.vault.load.assert_called_once_with(self.adapter, *self.binding)
        self.assertIsNone(self.vault.store.call_args.args[0]._private)
        self.api.request_peer_registration.assert_not_called()

    def test_register_uses_recovered_public_key_only(self):
        self.enrollment.register_existing(*self.ids, confirmed=True)
        self.api.request_peer_registration.assert_called_once_with(
            self.device, self.server, self.public.decode(), confirmed=True)
        self.adapter.generate.assert_not_called()
        self.vault.store.assert_not_called()

    def test_no_consent_no_network_or_storage(self):
        for method in (self.enrollment.prepare_new, self.enrollment.register_existing):
            with self.assertRaises(ApiError):
                method(*self.ids)
        self.api.me.assert_not_called()
        self.vault.has_record.assert_not_called()
        self.vault.load.assert_not_called()

    def test_existing_or_unreadable_record_never_replaced(self):
        self.vault.has_record.return_value = True
        with self.assertRaises(VaultError):
            self.enrollment.prepare_new(*self.ids, confirmed=True)
        self.vault.load.side_effect = VaultError("Unreadable record")
        with self.assertRaises(VaultError):
            self.enrollment.register_existing(*self.ids, confirmed=True)
        self.adapter.generate.assert_not_called()
        self.api.request_peer_registration.assert_not_called()

    def test_failed_registration_does_not_generate_or_retry(self):
        self.api.request_peer_registration.side_effect = ApiError("Request failed")
        with self.assertRaises(ApiError):
            self.enrollment.register_existing(*self.ids, confirmed=True)
        self.api.request_peer_registration.assert_called_once()
        self.adapter.generate.assert_not_called()
        self.vault.store.assert_not_called()

    def test_controller_account_and_device_checks(self):
        for attr, value in (
            ("controller_identity", "0" * 64),
            ("me", {"id": str(uuid4())}),
            ("devices", ([{"id": self.device, "platform": "windows",
                           "enabled": False}], False)),
            ("servers", ([{"id": self.server, "protocol": "openvpn",
                           "enabled": True}], False)),
        ):
            method = getattr(self.api, attr)
            original = method.return_value
            method.return_value = value
            with self.assertRaises(ApiError):
                self.enrollment.prepare_new(*self.ids, confirmed=True)
            method.return_value = original
        self.adapter.generate.assert_not_called()
        self.vault.load.assert_not_called()


class ControllerIdentityTests(unittest.TestCase):
    def test_normalization_and_separation(self):
        identity = UserApi("https://controller.example.org").controller_identity()
        self.assertEqual(identity, UserApi("https://CONTROLLER.example.org:443/").controller_identity())
        self.assertNotEqual(identity, UserApi("https://controller.example.org:444").controller_identity())
        self.assertNotEqual(identity, UserApi("https://other.example.org").controller_identity())
        with self.assertRaises(ApiError):
            UserApi("https://controller.example.org:0").controller_identity()


if __name__ == "__main__":
    unittest.main()
