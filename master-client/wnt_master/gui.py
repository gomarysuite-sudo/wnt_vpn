"""Development desktop client. All API work is serialized off the UI thread."""
import argparse
from datetime import datetime, timezone
import queue
import re
import threading
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

from .api import ApiError, MasterApi
from .ssh_preflight import probe
from .deployment_gui import PlanEditor


BG = "#17191d"
PANEL = "#22252b"
FG = "#f3f4f6"
ACCENT = "#ff922e"
MUTED = "#aeb4be"


class SshPreflightDialog(simpledialog.Dialog):
    """Ephemeral credential entry; never returns values on cancel."""
    def body(self, master):
        self.fields = []
        labels = ("Server IP", "SSH port", "SSH username", "SSH password",
                  "Verified host key SHA256 fingerprint")
        for i, label in enumerate(labels):
            ttk.Label(master, text=label).grid(row=i, column=0, sticky="w", padx=6, pady=4)
            entry = ttk.Entry(master, width=52, show="*" if i == 3 else "")
            entry.grid(row=i, column=1, padx=6, pady=4)
            self.fields.append(entry)
        self.fields[1].insert(0, "22")
        self.fields[2].insert(0, "root")
        ttk.Label(master, text="Obtain the fingerprint independently from your VPS provider or trusted console.\nRead-only checks; no Docker or VPN installation yet.",
                  wraplength=560).grid(row=5, column=0, columnspan=2, sticky="w", pady=6)
        return self.fields[0]

    def apply(self):
        self.result = tuple(entry.get() for entry in self.fields)
        self.fields[3].delete(0, tk.END)


class MasterWindow:
    def __init__(self, root, api):
        self.root, self.api = root, api
        self.results = queue.Queue()
        self.busy = False
        self.closing = False
        self.authenticated = False
        self.view = "login"
        self.removal_rows = {}
        self.removal_offset = 0
        self.removals_more = False
        self.report_rows = {}
        self.report_offset = 0
        self.reports_more = False
        self.report_filter = None
        self.access_user = None
        self.access_rows = {}
        self.access_offset = 0
        self.access_more = False
        self.server_rows = {}
        self.server_offset = 0
        self.servers_more = False
        self.user_offset = self.device_offset = 0
        self.users_more = self.devices_more = False
        self.user_id = None
        self.users = {}
        self.devices = {}
        root.title("WNT VPN Master | WHY NOT TEAM")
        root.geometry("1000x640")
        root.minsize(760, 500)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=PANEL,
                        font=("Segoe UI", 10))
        style.configure("TButton", background=PANEL, padding=8)
        style.map("TButton", foreground=[("disabled", MUTED)],
                  background=[("active", "#343942")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#101114")
        style.map("Accent.TButton", background=[("active", "#ffae65"),
                                                  ("disabled", PANEL)],
                  foreground=[("disabled", MUTED)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=FG, rowheight=28)
        style.map("Treeview", background=[("selected", "#92501c")],
                  foreground=[("selected", FG)])
        style.configure("Treeview.Heading", background=BG, foreground=FG)
        ttk.Label(root, text="WNT VPN MASTER", foreground=ACCENT,
                  font=("Segoe UI", 23, "bold")).pack(anchor="w", padx=24, pady=(20, 0))
        ttk.Label(root, text="WHY NOT TEAM  |  Development administration client",
                  foreground=MUTED).pack(anchor="w", padx=24, pady=(0, 15))
        self.status = tk.StringVar(value="Administrator login required.")
        ttk.Label(root, textvariable=self.status, wraplength=700).pack(
            side="bottom", fill="x", padx=24, pady=14)
        self.body = ttk.Frame(root, padding=24)
        self.body.pack(fill="both", expand=True)
        self.show_login()
        self.poll_id = root.after(60, self.poll)

    def clear_body(self):
        for widget in self.body.winfo_children():
            widget.destroy()

    def show_login(self):
        self.authenticated = False
        self.view = "login"
        self.removal_rows.clear()
        self.removal_offset = 0
        self.removals_more = False
        self.report_rows.clear()
        self.report_offset = 0
        self.reports_more = False
        self.report_filter = None
        self.access_user = None
        self.access_rows.clear()
        self.access_offset = 0
        self.access_more = False
        self.server_rows.clear()
        self.server_offset = 0
        self.servers_more = False
        self.clear_body()
        self.controls = []
        self.user_id = None
        self.users.clear()
        self.devices.clear()
        self.user_offset = self.device_offset = 0
        self.users_more = self.devices_more = False
        self.entries = []
        for label, secret in (("Administrator username", False),
                              ("Password", True), ("Six-digit MFA code", True)):
            ttk.Label(self.body, text=label).pack(anchor="w", pady=(8, 3))
            entry = ttk.Entry(self.body, width=38, show="*" if secret else "")
            entry.pack(anchor="w")
            self.entries.append(entry)
            self.controls.append(entry)
        button = ttk.Button(self.body, text="Sign in", style="Accent.TButton",
                            command=self.login)
        button.pack(anchor="w", pady=16)
        self.controls.append(button)
        self.entries[0].focus_set()

    def login(self):
        if self.busy:
            return
        username, password, code = (entry.get() for entry in self.entries)
        for entry in self.entries[1:]:
            entry.delete(0, tk.END)
        self.submit(lambda: self.api.login(username, password, code), self.logged_in)

    def logged_in(self, _):
        self.authenticated = True
        self.show_dashboard()
        self.refresh_users()

    def show_dashboard(self):
        self.view = "users"
        self.clear_body()
        self.controls = []
        toolbar = ttk.Frame(self.body)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="User and device inventory",
                  font=("Segoe UI", 15, "bold")).pack(side="left")
        self.add_button(toolbar, "Sign out", self.logout, side="right")
        self.add_button(toolbar, "Refresh", self.refresh_users, side="right")
        self.add_button(toolbar, "Servers", self.show_servers, side="right")
        self.add_button(toolbar, "Reports", self.show_reports, side="right")
        self.add_button(toolbar, "Revocations", self.show_revocations, side="right")
        content = ttk.Frame(self.body)
        content.pack(fill="both", expand=True, pady=12)
        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, weight=1)
        content.rowconfigure(0, weight=1)
        left, right = ttk.Frame(content), ttk.Frame(content)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self.user_tree = self.tree(left, ("username", "status"),
                                   ("User", "Account"))
        self.device_tree = self.tree(right, ("platform", "status"),
                                     ("Platform / device ID", "Device"))
        self.user_tree.bind("<<TreeviewSelect>>", self.on_user)
        self.device_tree.bind("<<TreeviewSelect>>", lambda _: self.update_controls())
        user_nav, device_nav = ttk.Frame(left), ttk.Frame(right)
        user_nav.pack(fill="x")
        device_nav.pack(fill="x")
        self.u_prev = self.add_button(user_nav, "Previous", lambda: self.change_users(-50))
        self.u_next = self.add_button(user_nav, "Next", lambda: self.change_users(50))
        account_actions = ttk.Frame(left)
        account_actions.pack(fill="x")
        self.access_button = self.add_button(account_actions, "Server access", self.show_access,
                                             style="Accent.TButton")
        self.account_toggle = self.add_button(account_actions, "Enable / disable", self.toggle_account)
        account_form = ttk.Frame(self.body)
        account_form.pack(fill="x", pady=6)
        ttk.Label(account_form, text="New username").grid(row=0, column=0, sticky="w")
        ttk.Label(account_form, text="Password (12+ characters)").grid(row=0, column=1, sticky="w")
        ttk.Label(account_form, text="Confirm password").grid(row=0, column=2, sticky="w")
        self.account_entries = []
        for i in range(3):
            entry = ttk.Entry(account_form, width=22, show="*" if i else "")
            entry.grid(row=1, column=i, padx=(0, 6), sticky="ew")
            account_form.columnconfigure(i, weight=1)
            self.account_entries.append(entry)
            self.controls.append(entry)
        self.add_button(self.body, "Create regular account", self.register_account,
                        style="Accent.TButton")
        self.d_prev = self.add_button(device_nav, "Previous", lambda: self.change_devices(-50))
        self.d_next = self.add_button(device_nav, "Next", lambda: self.change_devices(50))
        self.revoke_button = self.add_button(right, "Revoke selected device",
                                             self.revoke, style="Accent.TButton")
        ttk.Label(self.body, text="Device disabled in API does not prove tunnel revocation.",
                  foreground=MUTED, wraplength=650).pack(anchor="w", pady=4)
        self.update_controls()


    def register_account(self):
        if self.busy or self.closing or self.view != "users":
            return
        username, password, repeat = (entry.get() for entry in self.account_entries)
        # Clear both secret fields even on invalid input or cancelled confirmation.
        for entry in self.account_entries[1:]:
            entry.delete(0, tk.END)
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username)
                or not 12 <= len(password) <= 256 or password != repeat):
            messagebox.showerror("Create account", "Check username and matching passwords.",
                                 parent=self.root)
            return
        if not messagebox.askyesno("Create regular account",
                                   "Create " + username.lower() +
                                   "?\nNo VPN access is granted automatically.",
                                   parent=self.root):
            return
        self.submit(lambda: self.api.create_user(username, password, confirmed=True),
                    self.account_created)

    def account_created(self, _):
        self.account_entries[0].delete(0, tk.END)
        self.refresh_users()

    def toggle_account(self):
        if self.busy or self.closing or self.view != "users":
            return
        selected = self.user_tree.selection()
        row = self.users.get(selected[0]) if selected else None
        if row is None:
            return
        user, enabled = row["id"], not row["enabled"]
        warning = ("Enabling does not restore previously removed VPN peers."
                   if enabled else "Disabling revokes API sessions and queues peer removal. "
                   "Live VPN termination is not confirmed.")
        if not messagebox.askyesno("Confirm account state",
                                   ("Enable " if enabled else "Disable ") +
                                   row["username"] + "?\n" + user + "\n" + warning,
                                   parent=self.root):
            return
        self.submit(lambda: self.api.set_user_enabled(user, enabled, confirmed=True),
                    lambda _: self.refresh_users())

    def show_revocations(self):
        if self.busy or self.closing or not self.authenticated:
            return
        self.view = "revocations"
        self.removal_offset = 0
        self.clear_body()
        self.controls = []
        bar = ttk.Frame(self.body)
        bar.pack(fill="x")
        ttk.Label(bar, text="Peer removal monitor",
                  font=("Segoe UI", 15, "bold")).pack(side="left")
        self.add_button(bar, "Sign out", self.logout, side="right")
        self.add_button(bar, "Users", self.return_users, side="right")
        self.add_button(bar, "Refresh", self.refresh_revocations, side="right")
        panel = ttk.Frame(self.body)
        panel.pack(fill="both", expand=True, pady=8)
        self.removal_tree = self.tree(panel, ("device", "server", "revision", "status"),
                                      ("Device ID", "Server ID", "Revision", "Observation"))
        for col, width in (("device", 245), ("server", 245), ("revision", 70), ("status", 180)):
            self.removal_tree.column(col, width=width)
        self.removal_tree.bind("<<TreeviewSelect>>", lambda _: self.update_controls())
        nav = ttk.Frame(self.body)
        nav.pack(fill="x")
        self.v_prev = self.add_button(nav, "Previous", lambda: self.change_revocations(-50))
        self.v_next = self.add_button(nav, "Next", lambda: self.change_revocations(50))
        self.v_detail = self.add_button(nav, "Observation details", self.revocation_detail)
        ttk.Label(self.body, text="Pending means no matching receipt. Observed means historical live-interface absence only. Neither confirms permanent revocation.",
                  foreground=MUTED, wraplength=680).pack(anchor="w", pady=6)
        self.refresh_revocations()

    def refresh_revocations(self):
        if self.busy or self.closing or self.view != "revocations":
            return
        self.clear_inventory()
        offset = self.removal_offset
        self.submit(lambda: self.api.revocations(offset), self.display_revocations)

    def change_revocations(self, delta):
        if self.busy or self.closing or self.view != "revocations":
            return
        self.removal_offset = max(0, self.removal_offset + delta)
        self.refresh_revocations()

    def display_revocations(self, result):
        rows, self.removals_more = result
        for row in rows:
            self.removal_rows[row["intent_id"]] = row
            self.removal_tree.insert("", "end", iid=row["intent_id"], values=(
                row["device_id"], row["server_id"], row["revision"],
                "Pending agent" if row["status"] == "pending_agent" else "Live absence observed"))

    def revocation_detail(self):
        if self.busy or self.closing or self.view != "revocations":
            return
        selected = self.removal_tree.selection()
        row = self.removal_rows.get(selected[0]) if selected else None
        if row is None:
            return
        lines = ["Intent: " + row["intent_id"], "User: " + row["user_id"],
                 "Device: " + row["device_id"], "Server: " + row["server_id"],
                 "Revision: " + str(row["revision"]), "Status: " + row["status"]]
        if row["observed_at"] is not None:
            lines.extend(["Result: " + row["result_status"],
                          "Observed UTC: " + datetime.fromtimestamp(row["observed_at"], timezone.utc).isoformat(),
                          "Imported UTC: " + datetime.fromtimestamp(row["imported_at"], timezone.utc).isoformat()])
        lines.append("Not proof of permanent revocation or current tunnel state.")
        messagebox.showinfo("Removal observation", "\n".join(lines), parent=self.root)

    def show_reports(self):
        if self.busy or self.closing or not self.authenticated:
            return
        self.view = "reports"
        self.report_offset = 0
        self.report_filter = None
        self.clear_body()
        self.controls = []
        bar = ttk.Frame(self.body)
        bar.pack(fill="x")
        ttk.Label(bar, text="Diagnostic reports", font=("Segoe UI", 15, "bold")).pack(side="left")
        self.add_button(bar, "Sign out", self.logout, side="right")
        self.add_button(bar, "Users", self.return_users, side="right")
        self.add_button(bar, "Refresh", self.refresh_reports, side="right")
        filters = ttk.Frame(self.body)
        filters.pack(fill="x")
        for state in (None, *MasterApi.REPORT_STATES):
            self.add_button(filters, "All" if state is None else state.title(),
                            lambda value=state: self.filter_reports(value))
        self.report_filter_label = ttk.Label(filters, text="Filter: all")
        self.report_filter_label.pack(side="right")
        panel = ttk.Frame(self.body)
        panel.pack(fill="both", expand=True)
        self.report_tree = self.tree(panel, ("created", "platform", "engine", "protocol", "status"),
                                     ("Created (UTC)", "Platform", "Engine", "Protocol", "Status"))
        for col, width in (("created", 170), ("platform", 85), ("engine", 100),
                           ("protocol", 125), ("status", 100)):
            self.report_tree.column(col, width=width)
        self.report_tree.configure(height=5)
        self.report_tree.bind("<<TreeviewSelect>>", self.on_report)
        nav = ttk.Frame(self.body)
        nav.pack(fill="x")
        self.r_prev = self.add_button(nav, "Previous", lambda: self.change_reports(-50))
        self.r_next = self.add_button(nav, "Next", lambda: self.change_reports(50))
        self.r_status = {state: self.add_button(nav, state.title(),
                                               lambda value=state: self.change_report_status(value))
                         for state in MasterApi.REPORT_STATES}
        detail = ttk.Frame(self.body)
        detail.pack(fill="both", expand=True)
        self.report_text = tk.Text(detail, height=7, wrap="word", bg=PANEL, fg=FG,
                                   state="disabled", font=("Consolas", 10))
        scroll = ttk.Scrollbar(detail, command=self.report_text.yview)
        self.report_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.report_text.pack(fill="both", expand=True)
        ttk.Label(self.body, text="Structured consent-based reports only. Resolved is a support status, not proof of VPN repair.",
                  foreground=MUTED, wraplength=680).pack(anchor="w", pady=4)
        self.refresh_reports()

    def report_detail(self, value):
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", tk.END)
        self.report_text.insert("1.0", value)
        self.report_text.configure(state="disabled")

    def refresh_reports(self):
        if self.busy or self.closing or self.view != "reports":
            return
        self.clear_inventory()
        offset, status = self.report_offset, self.report_filter
        self.submit(lambda: self.api.diagnostics(offset, status), self.display_reports)

    def filter_reports(self, status):
        if self.busy or self.closing or self.view != "reports":
            return
        self.report_filter = status
        self.report_offset = 0
        self.report_filter_label.configure(text="Filter: " + (status or "all"))
        self.refresh_reports()

    def change_reports(self, delta):
        if self.busy or self.closing or self.view != "reports":
            return
        self.report_offset = max(0, self.report_offset + delta)
        self.refresh_reports()

    def display_reports(self, result):
        rows, self.reports_more = result
        for row in rows:
            self.report_rows[row["id"]] = row
            stamp = datetime.fromtimestamp(row["created_at"], timezone.utc).strftime("%Y-%m-%d %H:%M")
            self.report_tree.insert("", "end", iid=row["id"], values=(
                stamp, row["platform"], row["engine"], row["protocol"], row["status"]))

    def on_report(self, _):
        if self.view != "reports":
            return
        selected = self.report_tree.selection()
        row = self.report_rows.get(selected[0]) if selected else None
        if row is None:
            self.report_detail("")
        else:
            lines = ["Report: " + row["id"], "User: " + row["user_id"],
                     "Device: " + row["device_id"], "Server: " + (row["server_id"] or "None"),
                     "App: " + row["app_version"] + " | Engine: " + row["engine_version"],
                     "Network: " + row["network"], "Events:"]
            lines.extend(event["code"] + " / " + str(event["elapsed_ms"]) + " ms"
                         for event in row["events"])
            self.report_detail("\n".join(lines))
        self.update_controls()

    def change_report_status(self, status):
        if self.busy or self.closing or self.view != "reports":
            return
        selected = self.report_tree.selection()
        row = self.report_rows.get(selected[0]) if selected else None
        if row is None or status == row["status"] or status not in MasterApi.REPORT_STATES:
            return
        report_id = row["id"]
        if not messagebox.askyesno("Confirm support status",
                                   "Set report " + report_id + " to " + status +
                                   "?\nThis changes the support record only.", parent=self.root):
            return
        self.submit(lambda: self.api.set_report_status(report_id, status, confirmed=True),
                    lambda _: self.refresh_reports())

    def show_access(self):
        if self.busy or self.closing or self.view != "users":
            return
        selected = self.user_tree.selection()
        row = self.users.get(selected[0]) if selected else None
        if row is None:
            return
        self.access_user = dict(row)
        self.access_offset = 0
        self.view = "access"
        self.clear_body()
        self.controls = []
        bar = ttk.Frame(self.body)
        bar.pack(fill="x")
        ttk.Label(bar, text="Server access", font=("Segoe UI", 15, "bold")).pack(side="left")
        self.add_button(bar, "Sign out", self.logout, side="right")
        self.add_button(bar, "Users", self.return_users, side="right")
        self.add_button(bar, "Refresh", self.refresh_access, side="right")
        ttk.Label(self.body, text="Account: " + row["username"] + " / " + row["id"],
                  wraplength=680).pack(anchor="w", pady=6)
        panel = ttk.Frame(self.body)
        panel.pack(fill="both", expand=True, pady=8)
        self.access_tree = self.tree(panel, ("name", "region", "protocol", "catalog", "grant"),
                                     ("Server", "Region", "Protocol", "Catalog", "Grant"))
        for col, width in (("name", 160), ("region", 90), ("protocol", 125),
                           ("catalog", 90), ("grant", 100)):
            self.access_tree.column(col, width=width)
        self.access_tree.bind("<<TreeviewSelect>>", lambda _: self.update_controls())
        nav = ttk.Frame(self.body)
        nav.pack(fill="x")
        self.a_prev = self.add_button(nav, "Previous", lambda: self.change_access(-50))
        self.a_next = self.add_button(nav, "Next", lambda: self.change_access(50))
        self.a_toggle = self.add_button(nav, "Grant / revoke selected", self.toggle_access,
                                        style="Accent.TButton")
        ttk.Label(self.body,
                  text="Grants control catalog authorization. They do not prove an active VPN connection or immediate tunnel revocation.",
                  foreground=MUTED, wraplength=680).pack(anchor="w", pady=6)
        self.refresh_access()

    def refresh_access(self):
        if self.busy or self.closing or self.view != "access" or self.access_user is None:
            return
        self.clear_inventory()
        user, offset = self.access_user["id"], self.access_offset
        self.submit(lambda: self.api.user_server_access(user, offset), self.display_access)

    def display_access(self, result):
        rows, self.access_more = result
        for row in rows:
            self.access_rows[row["id"]] = row
            self.access_tree.insert("", "end", iid=row["id"], values=(
                row["name"], row["region"], row["protocol"],
                "Enabled" if row["enabled"] else "Disabled",
                "Granted" if row["granted"] else "Not granted"))

    def change_access(self, delta):
        if self.busy or self.closing or self.view != "access":
            return
        self.access_offset = max(0, self.access_offset + delta)
        self.refresh_access()

    def toggle_access(self):
        if self.busy or self.closing or self.view != "access" or self.access_user is None:
            return
        selected = self.access_tree.selection()
        row = self.access_rows.get(selected[0]) if selected else None
        if row is None:
            return
        user, server, granted = self.access_user["id"], row["id"], not row["granted"]
        warning = ("Granting access does not provision keys or restore removed peers."
                   if granted else "Revoking access queues peer removal; tunnel termination is not confirmed.")
        if not messagebox.askyesno("Confirm access change",
                                   ("Grant" if granted else "Revoke") + " catalog access?\nUser: " +
                                   self.access_user["username"] + " / " + user +
                                   "\nServer: " + row["name"] + " / " + server + "\n" + warning,
                                   parent=self.root):
            return
        self.submit(lambda: self.api.set_user_server_access(user, server, granted, confirmed=True),
                    lambda _: self.refresh_access())

    def show_servers(self):
        if self.busy or self.closing:
            return
        self.view = "servers"
        self.clear_body()
        self.controls = []
        bar = ttk.Frame(self.body)
        bar.pack(fill="x")
        ttk.Label(bar, text="Server catalog", font=("Segoe UI", 15, "bold")).pack(side="left")
        self.add_button(bar, "Sign out", self.logout, side="right")
        self.add_button(bar, "Users", self.return_users, side="right")
        self.add_button(bar, "Refresh", self.refresh_servers, side="right")
        panel = ttk.Frame(self.body)
        panel.pack(fill="both", expand=True, pady=8)
        self.server_tree = self.tree(panel, ("name", "region", "endpoint", "protocol", "status"),
                                     ("Name", "Region", "Endpoint", "Protocol", "Catalog"))
        for col, width in (("name", 140), ("region", 100), ("endpoint", 190),
                           ("protocol", 125), ("status", 90)):
            self.server_tree.column(col, width=width)
        self.server_tree.bind("<<TreeviewSelect>>", lambda _: self.update_controls())
        nav = ttk.Frame(self.body)
        nav.pack(fill="x")
        self.s_prev = self.add_button(nav, "Previous", lambda: self.change_servers(-50))
        self.s_next = self.add_button(nav, "Next", lambda: self.change_servers(50))
        self.s_toggle = self.add_button(nav, "Enable / disable selected", self.toggle_server)
        self.add_button(nav, "Plan deployment", self.show_deployment_plan)
        form = ttk.Frame(self.body)
        form.pack(fill="x", pady=6)
        self.server_entries = []
        for i, (label, width) in enumerate((("Name", 18), ("Region", 12),
                                            ("Host / IP", 22), ("Port", 7))):
            ttk.Label(form, text=label).grid(row=0, column=i, sticky="w")
            entry = ttk.Entry(form, width=width)
            entry.grid(row=1, column=i, padx=(0, 5), sticky="ew")
            form.columnconfigure(i, weight=1)
            self.server_entries.append(entry)
            self.controls.append(entry)
        ttk.Label(form, text="Protocol").grid(row=0, column=4, sticky="w")
        self.protocol = tk.StringVar(value="amneziawg")
        combo = ttk.Combobox(form, textvariable=self.protocol, state="readonly",
                             width=18, values=("amneziawg", "wireguard", "vless",
                             "openvpn", "openvpn-cloak", "openvpn-shadowsocks", "ikev2"))
        combo.grid(row=1, column=4, sticky="ew")
        self.controls.append(combo)
        self.add_button(self.body, "Register catalog entry", self.register_server,
                        style="Accent.TButton")
        self.add_button(self.body, "Automatic deployment: SSH preflight", self.ssh_preflight)
        ttk.Label(self.body, text="Catalog metadata only: no VPS installation, health check or tunnel shutdown.",
                  foreground=MUTED, wraplength=680).pack(anchor="w", pady=5)
        self.refresh_servers()

    def show_deployment_plan(self, *, inventory=None, host_label=None, ssh_port=22):
        if self.busy or self.closing or not self.authenticated or self.view != "servers":
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("WNT VPN — deployment compatibility")
        dialog.transient(self.root)
        dialog.configure(bg=BG)
        editor = PlanEditor(dialog, inventory=inventory, host_label=host_label, ssh_port=ssh_port)
        editor.pack(fill="both", expand=True)
        ttk.Button(dialog, text="Close", command=dialog.destroy).pack(pady=(0, 12))
        dialog.grab_set()
        self.root.wait_window(dialog)

    def ssh_preflight(self):
        if self.busy or self.closing or not self.authenticated or self.view != "servers":
            return
        dialog = SshPreflightDialog(self.root, title="Automatic VPN deployment — preflight")
        if dialog.result is None:
            return
        host, port_text, username, password, fingerprint = dialog.result
        dialog.result = None
        try:
            port = int(port_text)
        except ValueError:
            messagebox.showerror("SSH preflight", "Invalid SSH port.", parent=self.root)
            return
        if not messagebox.askyesno("Authorized server only",
                "Confirm this is your server or a server you are authorized to administer.\n"
                "Run read-only checks with the independently verified SSH host fingerprint?",
                parent=self.root):
            return

        def operation():
            # Recheck the administrator session before using local SSH credentials.
            self.api.servers(0)
            return probe(host, port, username, password, fingerprint, confirmed=True, inventory=True)

        self.submit(operation, lambda result: self.show_preflight_result(result, host, port))
        self.status.set("Checking SSH host identity and server prerequisites...")

    def show_preflight_result(self, inventory, host, port):
        report = inventory.preflight
        lines = [
            "OS: " + report.os + " " + report.version,
            "Architecture: " + report.architecture,
            "Supported initial deployment OS: " + ("yes" if report.supported else "no"),
            "Root / non-interactive sudo: " + ("yes" if report.privilege_ready else "no"),
            "Docker command present: " + ("yes" if report.docker_present else "no"),
            "Preflight: " + ("ready for installation review" if report.ready_for_review else "blocked"),
            f"Available RAM: {inventory.facts.available_ram_mib} MiB",
            f"Available disk: {inventory.facts.available_disk_mib} MiB",
            f"CPU: {inventory.facts.cpu_count}",
            f"Docker daemon: {inventory.docker_daemon}; containers: {inventory.container_count}",
            "No packages or containers installed. No catalog entry created.",
        ]
        messagebox.showinfo("SSH preflight", "\n".join(lines), parent=self.root)
        self.show_deployment_plan(inventory=inventory, host_label=host, ssh_port=port)

    def return_users(self):
        if self.busy or self.closing:
            return
        self.removal_rows.clear()
        self.removals_more = False
        self.report_rows.clear()
        self.reports_more = False
        self.access_user = None
        self.access_rows.clear()
        self.access_more = False
        self.show_dashboard()
        self.refresh_users()

    def refresh_servers(self):
        if self.busy or self.closing:
            return
        self.clear_inventory()
        offset = self.server_offset
        self.submit(lambda: self.api.servers(offset), self.display_servers)

    def display_servers(self, result):
        rows, self.servers_more = result
        for row in rows:
            self.server_rows[row["id"]] = row
            host = row["endpoint"]
            endpoint = ("[" + host + "]" if ":" in host else host) + ":" + str(row["port"])
            self.server_tree.insert("", "end", iid=row["id"], values=(
                row["name"], row["region"], endpoint, row["protocol"],
                "Enabled" if row["enabled"] else "Disabled"))

    def change_servers(self, delta):
        if self.busy or self.closing:
            return
        self.server_offset = max(0, self.server_offset + delta)
        self.refresh_servers()

    def register_server(self):
        if self.busy or self.closing:
            return
        name, region, endpoint, port = (entry.get() for entry in self.server_entries)
        try:
            if not port.isascii() or not port.isdigit() or len(port) > 5:
                raise ValueError()
            values = MasterApi._server_fields(name, region, endpoint, int(port), self.protocol.get())
        except (ValueError, ApiError):
            messagebox.showerror("Server catalog", "Check server fields.", parent=self.root)
            return
        if not messagebox.askyesno("Register server metadata",
                                   "Register " + values["name"] + "?\nThis does not provision a VPS.",
                                   parent=self.root):
            return
        self.submit(lambda: self.api.create_server(**values, confirmed=True), self.server_created)

    def server_created(self, _):
        for entry in self.server_entries:
            entry.delete(0, tk.END)
        self.refresh_servers()

    def toggle_server(self):
        if self.busy or self.closing:
            return
        selection = self.server_tree.selection()
        row = self.server_rows.get(selection[0]) if selection else None
        if not row:
            return
        enabled = not row["enabled"]
        warning = ("Enabling does not restore revoked peer access."
                   if enabled else "Disabling queues peer removals; live VPN shutdown is not confirmed.")
        if not messagebox.askyesno("Confirm catalog state",
                                   ("Enable " if enabled else "Disable ") + row["name"] +
                                   "?\n" + row["id"] + "\n" + warning, parent=self.root):
            return
        self.submit(lambda: self.api.set_server_enabled(row["id"], enabled, confirmed=True),
                    lambda _: self.refresh_servers())

    def add_button(self, parent, text, callback, *, side="left", style="TButton"):
        button = ttk.Button(parent, text=text, command=callback, style=style)
        button.pack(side=side, padx=3, pady=5)
        self.controls.append(button)
        return button

    @staticmethod
    def tree(parent, columns, headings):
        tree = ttk.Treeview(parent, columns=columns, show="headings", selectmode="browse")
        for col, heading in zip(columns, headings):
            tree.heading(col, text=heading)
            tree.column(col, width=210 if col != "status" else 85, stretch=True)
        scroll = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        return tree

    def update_controls(self):
        for widget in self.controls:
            widget.state(["disabled"] if self.busy or self.closing else ["!disabled"])
        if self.authenticated and self.view == "revocations":
            selected = self.removal_tree.selection()
            for button, allowed in ((self.v_prev, self.removal_offset > 0),
                                    (self.v_next, self.removals_more),
                                    (self.v_detail, bool(selected and selected[0] in self.removal_rows))):
                if not allowed or self.busy or self.closing:
                    button.state(["disabled"])
        elif self.authenticated and self.view == "reports":
            selected = self.report_tree.selection()
            row = self.report_rows.get(selected[0]) if selected else None
            for button, allowed in ((self.r_prev, self.report_offset > 0),
                                    (self.r_next, self.reports_more),
                                    *((button, row is not None and row["status"] != state)
                                      for state, button in self.r_status.items())):
                if not allowed or self.busy or self.closing:
                    button.state(["disabled"])
        elif self.authenticated and self.view == "access":
            selected = self.access_tree.selection()
            row = self.access_rows.get(selected[0]) if selected else None
            for button, allowed in ((self.a_prev, self.access_offset > 0),
                                    (self.a_next, self.access_more),
                                    (self.a_toggle, row is not None)):
                if not allowed or self.busy or self.closing:
                    button.state(["disabled"])
        elif self.authenticated and self.view == "servers":
            selected = self.server_tree.selection()
            row = self.server_rows.get(selected[0]) if selected else None
            for button, allowed in ((self.s_prev, self.server_offset > 0),
                                    (self.s_next, self.servers_more),
                                    (self.s_toggle, row is not None)):
                if not allowed or self.busy or self.closing:
                    button.state(["disabled"])
        elif self.authenticated and self.view == "users":
            selected = self.device_tree.selection()
            valid = bool(selected and self.devices.get(selected[0], {}).get("enabled"))
            user_selection = self.user_tree.selection()
            selected_user = bool(user_selection and user_selection[0] in self.users)
            for button, allowed in ((self.access_button, selected_user),
                                    (self.account_toggle, selected_user),
                                    (self.u_prev, self.user_offset > 0),
                                    (self.u_next, self.users_more),
                                    (self.d_prev, self.user_id is not None and self.device_offset > 0),
                                    (self.d_next, self.devices_more),
                                    (self.revoke_button, valid and self.user_id is not None)):
                if not allowed or self.busy or self.closing:
                    button.state(["disabled"])

    def submit(self, operation, done):
        if self.busy or self.closing:
            return
        self.busy = True
        self.status.set("Contacting controller...")
        self.update_controls()

        def run():
            try:
                self.results.put((done, operation(), None))
            except ApiError as exc:
                self.results.put((done, None, str(exc)))
            except Exception:
                self.results.put((done, None, "Unexpected client error; refresh before retrying."))

        self.worker = threading.Thread(target=run, daemon=True)
        self.worker.start()

    def poll(self):
        self.poll_id = None
        if self.closing and not self.busy:
            return  # Only wait_close consumes the final logout result.
        try:
            done, value, error = self.results.get_nowait()
        except queue.Empty:
            pass
        else:
            self.worker.join()
            self.worker = None
            self.busy = False
            if self.closing:
                self.finish_close()
                return
            if error:
                if done == self.logged_out:
                    self.show_login()  # API logout always discards its local token.
                # Any request failure invalidates the visible inventory, so
                # stale selections cannot trigger a second mutation.
                if self.authenticated:
                    self.clear_inventory()
                self.status.set(error)
                messagebox.showerror("WNT Master", error, parent=self.root)
            else:
                self.status.set("Ready.")
                # Restore entry state before completion callbacks clear forms.
                self.update_controls()
                done(value)
            self.update_controls()
        self.poll_id = self.root.after(60, self.poll)

    @staticmethod
    def empty_tree(tree):
        tree.delete(*tree.get_children())

    def clear_devices(self):
        self.devices.clear()
        self.devices_more = False
        self.empty_tree(self.device_tree)

    def clear_inventory(self):
        if self.view == "revocations":
            self.removal_rows.clear()
            self.removals_more = False
            self.empty_tree(self.removal_tree)
            return
        if self.view == "reports":
            self.report_rows.clear()
            self.reports_more = False
            self.empty_tree(self.report_tree)
            self.report_detail("")
            return
        if self.view == "access":
            self.access_rows.clear()
            self.access_more = False
            self.empty_tree(self.access_tree)
            return
        if self.view == "servers":
            self.server_rows.clear()
            self.servers_more = False
            self.empty_tree(self.server_tree)
            return
        self.users.clear()
        self.user_id = None
        self.users_more = False
        self.empty_tree(self.user_tree)
        self.clear_devices()

    def refresh_users(self):
        if self.busy:
            return
        self.clear_inventory()
        offset = self.user_offset
        self.submit(lambda: self.api.users(offset), self.display_users)

    def change_users(self, delta):
        if self.busy:
            return
        self.user_offset += delta
        self.refresh_users()

    def display_users(self, result):
        rows, self.users_more = result
        for row in rows:
            self.users[row["id"]] = row
            self.user_tree.insert("", "end", iid=row["id"],
                                  values=(row["username"], "Enabled" if row["enabled"] else "Disabled"))

    def on_user(self, _):
        if self.busy or self.view != "users":
            return
        selected = self.user_tree.selection()
        if not selected or selected[0] not in self.users:
            self.user_id = None
            self.clear_devices()
            self.update_controls()
            return
        self.user_id = selected[0]
        self.device_offset = 0
        self.refresh_devices()

    def refresh_devices(self):
        if self.busy or self.user_id is None:
            return
        self.clear_devices()
        user, offset = self.user_id, self.device_offset
        self.submit(lambda: self.api.devices(user, offset), self.display_devices)

    def display_devices(self, result):
        rows, self.devices_more = result
        # The user selection can change visually while the request runs.
        if self.user_tree.selection() != (self.user_id,):
            self.user_id = None
            self.clear_devices()
            self.user_tree.selection_remove(*self.user_tree.selection())
            self.status.set("Select a user again to load devices.")
            return
        for row in rows:
            self.devices[row["id"]] = row
            self.device_tree.insert("", "end", iid=row["id"],
                                    values=(row["platform"] + " / " + row["id"],
                                            "Enabled" if row["enabled"] else "Disabled"))

    def change_devices(self, delta):
        if self.busy:
            return
        self.device_offset += delta
        self.refresh_devices()

    def revoke(self):
        if self.busy or self.user_id is None:
            return
        selection = self.device_tree.selection()
        if not selection or not self.devices.get(selection[0], {}).get("enabled"):
            return
        user, device = self.user_id, selection[0]
        if self.user_tree.selection() != (user,):
            return
        if not messagebox.askyesno("Confirm device revocation",
                                   "Disable device " + device + "?\n"
                                   "This action cannot be undone here.\n"
                                   "Actual tunnel revocation is not confirmed.",
                                   parent=self.root):
            return
        self.submit(lambda: self.api.revoke(user, device, confirmed=True),
                    self.revoked)

    def revoked(self, result):
        self.status.set("Device disabled in API: " + result["vpn_revocation"])
        messagebox.showinfo("Device disabled",
                            "Controller status: " + result["vpn_revocation"] +
                            "\nThis is not proof of tunnel termination.",
                            parent=self.root)
        self.refresh_devices()

    def logout(self):
        if not self.busy:
            self.submit(self.api.logout, self.logged_out)

    def logged_out(self, _):
        self.show_login()
        self.status.set("Administrator login required.")

    def close(self):
        if self.closing:
            return
        self.closing = True
        self.update_controls()
        if not self.busy:
            self.finish_close()

    def finish_close(self):
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
            self.poll_id = None
        # No concurrent logout while an API mutation is in progress.
        def logout_worker():
            try:
                self.api.logout()
            except Exception:
                pass
            finally:
                self.results.put((None, None, None))

        self.worker = threading.Thread(target=logout_worker, daemon=True)
        self.worker.start()
        self.status.set("Closing session...")
        self.close_id = self.root.after(60, self.wait_close)

    def wait_close(self):
        self.close_id = None
        try:
            self.results.get_nowait()
        except queue.Empty:
            self.close_id = self.root.after(60, self.wait_close)
        else:
            self.worker.join()
            self.worker = None
            self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description="WNT VPN Master desktop (development)")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--allow-local-http", action="store_true")
    args = parser.parse_args()
    try:
        api = MasterApi(args.origin, allow_local_http=args.allow_local_http)
    except ApiError as exc:
        parser.error(str(exc))
    root = tk.Tk()
    MasterWindow(root, api)
    root.mainloop()


if __name__ == "__main__":
    main()
