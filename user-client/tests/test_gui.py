import gc
import os
import time
import tkinter as tk
import unittest
from unittest.mock import patch
from uuid import uuid4

from wnt_user.api import ApiError
from wnt_user.gui import UserWindow


ACCOUNT = {"id": str(uuid4()), "username": "alice"}
SERVER = {"id": str(uuid4()), "name": "Lab", "region": "DE", "protocol": "wireguard"}
DEVICE = {"id": str(uuid4()), "platform": "windows", "enabled": True}


class FakeApi:
    def __init__(self):
        self.enrolled = False
        self.fail = False
        self.logouts = 0

    def login(self, username, password):
        return dict(ACCOUNT)

    def me(self):
        if self.fail:
            raise ApiError("Session expired")
        return dict(ACCOUNT)

    def servers(self, offset):
        return [dict(SERVER)], False

    def devices(self, offset):
        return ([dict(DEVICE)] if self.enrolled else []), False

    def register_device(self, platform, *, confirmed=False):
        if platform != "windows" or confirmed is not True:
            raise ApiError("Confirmation required")
        self.enrolled = True
        return dict(DEVICE)

    def logout(self):
        self.logouts += 1


@unittest.skipUnless(os.getenv("WNT_GUI_TEST") == "1", "requires graphical test environment")
class GuiTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.api = FakeApi()
        self.window = UserWindow(self.root, self.api, host_platform="Windows")

    def tearDown(self):
        try:
            if self.root.winfo_exists():
                if self.window.poll_id is not None:
                    self.root.after_cancel(self.window.poll_id)
                if self.window.worker is not None:
                    self.window.worker.join(timeout=10)
                self.root.destroy()
        except tk.TclError:
            pass
        finally:
            self.window = self.root = None
            gc.collect()

    def wait(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return
            time.sleep(0.01)
        self.fail("GUI did not reach expected state")

    def sign_in(self):
        self.window.entries[0].insert(0, "alice")
        self.window.entries[1].insert(0, "test-password")
        self.window.login()
        self.assertEqual(self.window.entries[1].get(), "")
        self.wait(lambda: self.window.account is not None and not self.window.busy)

    def test_inventory_enrollment_and_logout(self):
        self.sign_in()
        self.assertEqual(self.window.server_tree.get_children(), (SERVER["id"],))
        self.assertEqual(self.window.device_tree.get_children(), ())
        with patch("wnt_user.gui.messagebox.askyesno", return_value=False):
            self.window.register_device()
        self.assertFalse(self.api.enrolled)
        with patch("wnt_user.gui.messagebox.askyesno", return_value=True), patch("wnt_user.gui.messagebox.showinfo"):
            self.window.register_device()
            self.wait(lambda: not self.window.busy)
        self.assertEqual(self.window.device_tree.get_children(), (DEVICE["id"],))
        self.window.logout()
        self.wait(lambda: self.window.account is None and not self.window.busy)
        self.assertEqual(self.api.logouts, 1)

    def test_expired_session_clears_inventory(self):
        self.sign_in()
        self.api.fail = True
        self.window.refresh()
        self.wait(lambda: self.window.account is None and not self.window.busy)
        self.assertIn("Session expired", self.window.status.get())
        self.assertEqual(self.api.logouts, 1)

    def test_non_windows_enrollment_disabled(self):
        self.window.host_platform = "Linux"
        self.sign_in()
        self.assertIn("disabled", self.window.enroll.state())
        self.window.register_device()
        self.assertFalse(self.api.enrolled)


if __name__ == "__main__":
    unittest.main()
