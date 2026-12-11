import gc
import os
import time
import tkinter as tk
import unittest
from unittest.mock import patch
from uuid import uuid4

from wnt_master.api import ApiError
from wnt_master.gui import MasterWindow
from wnt_master.deployment_gui import PlanEditor
from wnt_master.deployment_plan import HostFacts
from wnt_master.host_inventory import Inventory
from wnt_master.ssh_preflight import Preflight


USER, DEVICE, SERVER, NEW_USER, REPORT = (str(uuid4()) for _ in range(5))


class FakeApi:
    def __init__(self):
        self.enabled = True
        self.logouts = 0
        self.fail_logout = False
        self.calls = []
        self.catalog = []
        self.removals = []
        self.reports = [{"id": REPORT, "user_id": USER, "device_id": DEVICE,
                         "server_id": None, "app_version": "1.2.3", "engine_version": "2.0",
                         "engine": "amnezia", "network": "wifi", "platform": "windows",
                         "protocol": "wireguard", "created_at": 1760000000, "status": "new",
                         "events": [{"code": "WNT-1001", "elapsed_ms": 250}]}]
        self.granted = False
        self.accounts = [{"id": USER, "username": "demo", "enabled": True}]

    def login(self, username, password, code):
        self.calls.append(("login", username))
        if (username, password, code) != ("master", "test-password", "123456"):
            raise ApiError("Invalid login")

    def users(self, offset):
        return [dict(row) for row in self.accounts], False

    def create_user(self, username, password, *, confirmed=False):
        if not confirmed or password != "development-only-password":
            raise ApiError("Invalid creation")
        row = {"id": NEW_USER, "username": username.lower(), "enabled": True}
        self.accounts.append(row)
        return dict(row)

    def set_user_enabled(self, user_id, enabled, *, confirmed=False):
        if not confirmed or user_id != NEW_USER:
            raise ApiError("Invalid target")
        row = next(row for row in self.accounts if row["id"] == user_id)
        row["enabled"] = enabled
        return dict(row)

    def devices(self, user_id, offset):
        if user_id == NEW_USER:
            return [], False
        if user_id != USER:
            raise ApiError("Wrong user")
        return [{"id": DEVICE, "platform": "windows", "enabled": self.enabled}], False

    def revoke(self, user_id, device_id, *, confirmed=False):
        if (user_id, device_id, confirmed) != (USER, DEVICE, True):
            raise ApiError("Wrong target")
        self.enabled = False
        return {"vpn_revocation": "pending_agent"}

    def servers(self, offset):
        return [dict(row) for row in self.catalog], False

    def create_server(self, *, confirmed=False, **fields):
        if not confirmed:
            raise ApiError("Confirmation required")
        row = {**fields, "id": SERVER, "enabled": True}
        self.catalog.append(row)
        return dict(row)

    def set_server_enabled(self, server_id, enabled, *, confirmed=False):
        if server_id != SERVER or not confirmed:
            raise ApiError("Invalid change")
        self.catalog[0]["enabled"] = enabled
        return dict(self.catalog[0])

    def user_server_access(self, user_id, offset):
        if user_id != USER:
            raise ApiError("Wrong user")
        return [{**row, "granted": self.granted} for row in self.catalog], False

    def set_user_server_access(self, user_id, server_id, granted, *, confirmed=False):
        if (user_id, server_id, confirmed) != (USER, SERVER, True):
            raise ApiError("Invalid grant target")
        self.granted = granted

    def revocations(self, offset):
        return [dict(row) for row in self.removals], False

    def diagnostics(self, offset, status=None):
        return [dict(row) for row in self.reports if status is None or row["status"] == status], False

    def set_report_status(self, report_id, status, *, confirmed=False):
        if report_id != REPORT or not confirmed:
            raise ApiError("Invalid report mutation")
        self.reports[0]["status"] = status
        return dict(self.reports[0])

    def logout(self):
        self.logouts += 1
        if self.fail_logout:
            raise ApiError("Logout unavailable")


@unittest.skipUnless(os.environ.get("WNT_GUI_TEST") == "1", "requires graphical test environment")
class GuiTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.api = FakeApi()
        self.window = MasterWindow(self.root, self.api)
        self.dialogs = [
            patch("wnt_master.gui.messagebox.askyesno", return_value=True),
            patch("wnt_master.gui.messagebox.showinfo"),
            patch("wnt_master.gui.messagebox.showerror"),
        ]
        for dialog in self.dialogs:
            dialog.start()
            self.addCleanup(dialog.stop)

    def tearDown(self):
        try:
            if self.root.winfo_exists():
                if self.window.poll_id is not None:
                    self.root.after_cancel(self.window.poll_id)
                if self.window.busy:
                    self.window.worker.join(timeout=10)
                self.root.destroy()
        except tk.TclError:
            pass
        finally:
            # Release Tk objects and cycles on the owning thread before a
            # subsequent test starts a new API worker.
            self.window = None
            self.root = None
            gc.collect()

    def wait(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return
            time.sleep(.02)
        self.fail("GUI state did not settle")

    def sign_in(self):
        for entry, value in zip(self.window.entries, ("master", "test-password", "123456")):
            entry.insert(0, value)
        self.window.login()
        self.wait(lambda: self.window.authenticated and USER in self.window.users
                  and not self.window.busy)

    def test_deployment_editor_rejects_all_selected_and_recovers(self):
        dialog = tk.Toplevel(self.root)
        try:
            editor = PlanEditor(dialog)
            editor.pack(fill="both", expand=True)
            self.root.update()
            self.assertTrue(editor.review.valid)
            self.assertTrue(editor.deploy_button.instate(["disabled"]))
            for variable in editor.selected.values():
                variable.set(True)
            self.assertFalse(editor.review.valid)
            self.assertIn("443/TCP conflict", editor.feedback.get("1.0", tk.END))
            self.assertTrue(editor.deploy_button.instate(["disabled"]))
            editor.reset_recommended()
            self.assertTrue(editor.review.valid)
            editor.ports["wireguard"].set("51821")
            self.assertFalse(editor.review.valid)
            self.assertIn("51821/UDP conflict", editor.feedback.get("1.0", tk.END))
            editor.ports["wireguard"].set("51820")
            self.assertTrue(editor.review.valid)
            self.assertFalse(editor.review.installable)
            self.assertTrue(editor.deploy_button.instate(["disabled"]))
        finally:
            dialog.destroy()

    def test_deployment_editor_uses_scanned_ports_and_preserves_ssh_port(self):
        dialog = tk.Toplevel(self.root)
        try:
            inventory = Inventory(Preflight("ubuntu", "24.04", "x86_64", True, True, True),
                HostFacts(4096, 16384, 4, frozenset({("tcp", 443), ("tcp", 2222)})),
                1, "local")
            editor = PlanEditor(dialog, inventory=inventory, host_label="192.0.2.1",
                                ssh_port=2222)
            editor.pack(fill="both", expand=True)
            self.root.update()
            self.assertFalse(editor.review.valid)
            self.assertIn("443/TCP already occupied", editor.feedback.get("1.0", tk.END))
            editor.ports["vless-vision-reality"].set("8443")
            self.assertTrue(editor.review.valid)
            self.assertFalse(editor.review.installable)
            editor.reset_recommended()
            self.assertEqual(editor.ssh_port.get(), "2222")
            self.assertFalse(editor.review.valid)
            self.assertTrue(editor.deploy_button.instate(["disabled"]))
        finally:
            dialog.destroy()

    def test_device_revocation_and_signout(self):
        self.sign_in()
        self.window.user_tree.selection_set(USER)
        self.wait(lambda: DEVICE in self.window.devices and not self.window.busy)
        self.window.device_tree.selection_set(DEVICE)
        self.window.revoke()
        self.wait(lambda: not self.window.busy and DEVICE in self.window.devices
                  and self.window.devices[DEVICE]["enabled"] is False)
        self.assertFalse(self.api.enabled)
        self.window.logout()
        self.wait(lambda: not self.window.authenticated and not self.window.busy)
        self.assertEqual(self.api.logouts, 1)

    def test_server_catalog_navigation_and_mutation(self):
        self.sign_in()
        self.window.show_servers()
        self.wait(lambda: self.window.view == "servers" and not self.window.busy)
        for entry, value in zip(self.window.server_entries,
                                ("Lab", "EU", "vpn.example.org", "51820")):
            entry.insert(0, value)
        self.window.register_server()
        self.wait(lambda: SERVER in self.window.server_rows and not self.window.busy)
        self.window.server_tree.selection_set(SERVER)
        self.window.toggle_server()
        self.wait(lambda: SERVER in self.window.server_rows and not self.window.busy
                  and not self.window.server_rows[SERVER]["enabled"])
        self.assertFalse(self.api.catalog[0]["enabled"])
        self.window.return_users()
        self.wait(lambda: self.window.view == "users" and USER in self.window.users
                  and not self.window.busy)
        self.window.show_servers()
        self.wait(lambda: SERVER in self.window.server_rows and not self.window.busy)
        self.window.logout()
        self.wait(lambda: not self.window.authenticated and not self.window.busy)
        self.assertEqual(self.window.server_rows, {})

    def test_user_server_access_grant_revoke_and_navigation(self):
        self.api.catalog = [{"id": SERVER, "name": "Lab", "region": "EU",
                             "endpoint": "vpn.example.org", "port": 51820,
                             "protocol": "wireguard", "enabled": True}]
        self.sign_in()
        self.window.user_tree.selection_set(USER)
        self.wait(lambda: DEVICE in self.window.devices and not self.window.busy)
        self.window.show_access()
        self.wait(lambda: SERVER in self.window.access_rows and not self.window.busy)
        self.assertEqual(self.window.access_user["id"], USER)
        self.assertFalse(self.window.access_rows[SERVER]["granted"])
        self.window.access_tree.selection_set(SERVER)
        self.window.toggle_access()
        self.wait(lambda: SERVER in self.window.access_rows and not self.window.busy
                  and self.window.access_rows[SERVER]["granted"])
        self.assertTrue(self.api.granted)
        self.window.access_tree.selection_set(SERVER)
        self.window.toggle_access()
        self.wait(lambda: SERVER in self.window.access_rows and not self.window.busy
                  and not self.window.access_rows[SERVER]["granted"])
        self.assertFalse(self.api.granted)
        self.window.return_users()
        self.wait(lambda: self.window.view == "users" and USER in self.window.users
                  and not self.window.busy)
        self.assertIsNone(self.window.access_user)
        self.window.user_tree.selection_set(USER)
        self.wait(lambda: DEVICE in self.window.devices and not self.window.busy)
        self.window.show_access()
        self.wait(lambda: SERVER in self.window.access_rows and not self.window.busy)
        self.window.logout()
        self.wait(lambda: not self.window.authenticated and not self.window.busy)
        self.assertEqual(self.window.access_rows, {})
        self.assertIsNone(self.window.access_user)

    def test_account_creation_and_state(self):
        self.sign_in()
        for entry, value in zip(self.window.account_entries,
                                ("Alice", "development-only-password", "mismatch")):
            entry.insert(0, value)
        self.window.register_account()
        self.assertFalse(self.window.busy)
        self.assertEqual(len(self.api.accounts), 1)
        self.assertEqual([e.get() for e in self.window.account_entries[1:]], ["", ""])
        for entry in self.window.account_entries[1:]:
            entry.insert(0, "development-only-password")
        self.window.register_account()
        self.wait(lambda: NEW_USER in self.window.users and not self.window.busy)
        self.assertEqual(self.window.users[NEW_USER]["username"], "alice")
        self.assertEqual([e.get() for e in self.window.account_entries], ["", "", ""])
        self.window.user_tree.selection_set(NEW_USER)
        self.wait(lambda: self.window.user_id == NEW_USER and not self.window.busy)
        self.window.toggle_account()
        self.wait(lambda: NEW_USER in self.window.users and not self.window.busy
                  and not self.window.users[NEW_USER]["enabled"])
        self.window.user_tree.selection_set(NEW_USER)
        self.wait(lambda: self.window.user_id == NEW_USER and not self.window.busy)
        self.window.toggle_account()
        self.wait(lambda: NEW_USER in self.window.users and not self.window.busy
                  and self.window.users[NEW_USER]["enabled"])

    def test_report_filters_details_status_and_cleanup(self):
        self.sign_in()
        self.window.show_reports()
        self.wait(lambda: REPORT in self.window.report_rows and not self.window.busy)
        self.window.report_tree.selection_set(REPORT)
        self.wait(lambda: "WNT-1001" in self.window.report_text.get("1.0", tk.END))
        self.assertIn("250 ms", self.window.report_text.get("1.0", tk.END))
        self.assertEqual(self.window.report_text.cget("state"), "disabled")
        self.window.change_report_status("investigating")
        self.wait(lambda: REPORT in self.window.report_rows and not self.window.busy
                  and self.window.report_rows[REPORT]["status"] == "investigating")
        self.window.filter_reports("new")
        self.wait(lambda: not self.window.busy)
        self.assertEqual(self.window.report_rows, {})
        self.assertEqual(self.window.report_text.get("1.0", tk.END).strip(), "")
        self.window.filter_reports("investigating")
        self.wait(lambda: REPORT in self.window.report_rows and not self.window.busy)
        self.window.return_users()
        self.wait(lambda: USER in self.window.users and not self.window.busy)
        self.assertEqual(self.window.report_rows, {})
        self.window.show_reports()
        self.wait(lambda: REPORT in self.window.report_rows and not self.window.busy)
        self.window.logout()
        self.wait(lambda: not self.window.authenticated and not self.window.busy)
        self.assertEqual(self.window.report_rows, {})

    def test_revocation_monitor_refresh_and_cleanup(self):
        row = {"intent_id": REPORT, "user_id": USER, "device_id": DEVICE,
               "server_id": SERVER, "revision": 2, "status": "pending_agent",
               "result_status": None, "observed_at": None, "imported_at": None}
        self.api.removals = [row]
        self.sign_in()
        self.window.show_revocations()
        self.wait(lambda: REPORT in self.window.removal_rows and not self.window.busy)
        self.assertIn("Pending agent", self.window.removal_tree.item(REPORT, "values"))
        self.api.removals = [{**row, "status": "live_removal_observed_only",
                              "result_status": "already_absent_from_live_interface",
                              "observed_at": 1760000000, "imported_at": 1760000001}]
        self.window.refresh_revocations()
        self.wait(lambda: REPORT in self.window.removal_rows and not self.window.busy)
        self.assertIn("Live absence observed", self.window.removal_tree.item(REPORT, "values"))
        self.window.removal_tree.selection_set(REPORT)
        with patch("wnt_master.gui.messagebox.showinfo") as dialog:
            self.window.revocation_detail()
            self.assertIn("Not proof of permanent revocation", dialog.call_args.args[1])
        self.window.return_users()
        self.wait(lambda: USER in self.window.users and not self.window.busy)
        self.assertEqual(self.window.removal_rows, {})
        self.window.show_revocations()
        self.wait(lambda: REPORT in self.window.removal_rows and not self.window.busy)
        self.window.logout()
        self.wait(lambda: not self.window.authenticated and not self.window.busy)
        self.assertEqual(self.window.removal_rows, {})

    def test_failed_logout_clears_dashboard(self):
        self.sign_in()
        self.api.fail_logout = True
        self.window.logout()
        self.wait(lambda: not self.window.authenticated and not self.window.busy)
        self.assertEqual(self.window.users, {})
        self.assertEqual(self.window.devices, {})

    def test_idle_close_destroys_window(self):
        self.sign_in()
        self.window.close()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                self.root.update()
                self.root.winfo_exists()
            except tk.TclError:
                self.assertEqual(self.api.logouts, 1)
                return
            time.sleep(.02)
        self.fail("GUI did not close")


if __name__ == "__main__":
    unittest.main()
