from dataclasses import replace
import hashlib
import json
import unittest
from unittest.mock import Mock
from uuid import uuid4

from wnt_user.api import ApiError
from wnt_user.diagnostics import prepare_preview, submit_preview


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.api.me.return_value = {"id": str(uuid4())}
        self.api.controller_identity.return_value = "a" * 64
        self.api._request.return_value = {"id": str(uuid4()), "status": "new",
                                          "created_at": 1234}
        self.data = {"device_id": str(uuid4()), "server_id": None,
                     "app_version": "1.0", "engine_version": "1.2",
                     "engine": "amnezia", "protocol": "wireguard",
                     "network": "unknown", "events": [{"code": "WNT-1001",
                                                       "elapsed_ms": 100}]}

    def send(self, preview, **kwargs):
        options = {"reviewed_sha256": preview.sha256, "confirmed": True,
                   "allow_direct_transport": True}
        options.update(kwargs)
        return submit_preview(self.api, preview, **options)

    def test_exact_reviewed_fields_sent_and_input_changes_ignored(self):
        preview = prepare_preview(self.api, self.data)
        self.api._request.assert_not_called()
        self.data["events"][0]["elapsed_ms"] = 999
        self.data["password"] = "not-for-upload"
        result = self.send(preview)
        self.assertEqual(result["status"], "new")
        self.api._request.assert_called_once_with(
            "POST", "/v1/diagnostics", payload=json.loads(preview.body), expected=201)
        self.assertEqual(json.loads(preview.body)["events"][0]["elapsed_ms"], 100)
        self.assertNotIn("password", preview.body)

    def test_consent_and_digest_required(self):
        preview = prepare_preview(self.api, self.data)
        for kwargs in ({"confirmed": False}, {"confirmed": 1},
                       {"allow_direct_transport": False},
                       {"reviewed_sha256": "0" * 64}):
            with self.assertRaises(ApiError):
                self.send(preview, **kwargs)
        self.api._request.assert_not_called()

    def test_reject_extra_fields_and_invalid_events(self):
        for changed in ({**self.data, "logs": "private text"},
                        {**self.data, "events": [{"code": "WNT-1001", "elapsed_ms": True}]},
                        {**self.data, "events": [{"code": "WNT-1001", "elapsed_ms": 1,
                                                "raw": "secret"}]},
                        {**self.data, "events": []},
                        {**self.data, "engine_version": "https://example.org"},
                        {**self.data, "events": [{"code": "WNT-9999", "elapsed_ms": 1}]}):
            with self.assertRaises(ApiError):
                prepare_preview(self.api, changed)
        self.api.me.assert_not_called()

    def test_forged_snapshot_with_extra_fields_rejected(self):
        preview = prepare_preview(self.api, self.data)
        body = json.dumps({**json.loads(preview.body), "token": "private"})
        changed = replace(preview, body=body,
                          sha256=hashlib.sha256(body.encode()).hexdigest())
        with self.assertRaises(ApiError):
            self.send(changed)
        self.api._request.assert_not_called()

    def test_changed_account_or_origin_rejected(self):
        preview = prepare_preview(self.api, self.data)
        old = self.api.me.return_value
        self.api.me.return_value = {"id": str(uuid4())}
        with self.assertRaises(ApiError):
            self.send(preview)
        self.api.me.return_value = old
        self.api.controller_identity.return_value = "b" * 64
        with self.assertRaises(ApiError):
            self.send(preview)
        self.api._request.assert_not_called()

    def test_submission_failure_never_retried(self):
        preview = prepare_preview(self.api, self.data)
        self.api._request.side_effect = ApiError("Controller unavailable")
        with self.assertRaises(ApiError):
            self.send(preview)
        self.api._request.assert_called_once()


if __name__ == "__main__":
    unittest.main()
