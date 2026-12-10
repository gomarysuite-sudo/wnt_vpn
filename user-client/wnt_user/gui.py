"""Development User desktop: account and catalog only, no tunnel backend."""
import argparse
import platform
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox

from .api import ApiError, UserApi

BG = "#17191d"
PANEL = "#22252b"
FG = "#f3f4f6"
ACCENT = "#ff922e"
MUTED = "#aeb4be"


class UserWindow:
    def __init__(self, root, api, *, host_platform=None):
        self.root, self.api = root, api
        self.host_platform = host_platform or platform.system()
        self.results = queue.Queue()
        self.worker = None
        self.poll_id = None
        self.busy = self.closing = False
        self.account = None
        self.server_offset = self.device_offset = 0
        self.servers_more = self.devices_more = False
        root.title("WNT VPN User | WHY NOT TEAM")
        root.geometry("900x600")
        root.minsize(720, 480)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=PANEL,
                        font=("Segoe UI", 10))
        style.configure("TButton", background=PANEL, padding=8)
        style.map("TButton", foreground=[("disabled", MUTED)])
        style.configure("Accent.TButton", background=ACCENT, foreground=BG)
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=FG, rowheight=28)
        style.map("Treeview", background=[("selected", "#92501c")])
        ttk.Label(root, text="WNT VPN USER", foreground=ACCENT,
                  font=("Segoe UI", 24, "bold")).pack(anchor="w", padx=24, pady=(20, 0))
        ttk.Label(root, text="WHY NOT TEAM  |  Development client",
                  foreground=MUTED).pack(anchor="w", padx=24)
        ttk.Label(root, text="VPN unavailable — tunnel engine not integrated",
                  foreground=ACCENT).pack(anchor="w", padx=24, pady=8)
        self.status = tk.StringVar()
        ttk.Label(root, textvariable=self.status, wraplength=670).pack(
            side="bottom", fill="x", padx=24, pady=12)
        self.body = ttk.Frame(root, padding=24)
        self.body.pack(fill="both", expand=True)
        self.show_login()
        self.poll_id = root.after(60, self.poll)

    def clear_body(self):
        for widget in self.body.winfo_children():
            widget.destroy()
        self.controls = []

    def button(self, parent, label, action, *, accent=False):
        widget = ttk.Button(parent, text=label, command=action,
                            style="Accent.TButton" if accent else "TButton")
        widget.pack(side="left", padx=3, pady=5)
        self.controls.append(widget)
        return widget

    def show_login(self):
        self.account = None
        self.server_offset = self.device_offset = 0
        self.servers_more = self.devices_more = False
        self.clear_body()
        self.status.set("Sign in to view your authorized servers.")
        self.entries = []
        for label, secret in (("Username", False), ("Password", True)):
            ttk.Label(self.body, text=label).pack(anchor="w", pady=(8, 3))
            field = ttk.Entry(self.body, width=38, show="*" if secret else "")
            field.pack(anchor="w")
            self.entries.append(field)
            self.controls.append(field)
        bar = ttk.Frame(self.body)
        bar.pack(anchor="w", pady=12)
        self.button(bar, "Sign in", self.login, accent=True)
        self.entries[0].focus_set()
        self.update_controls()

    def login(self):
        if self.busy or self.closing or self.account is not None:
            return
        username, password = (field.get() for field in self.entries)
        self.entries[1].delete(0, tk.END)
        self.submit(lambda: self.api.login(username, password), self.logged_in)

    def logged_in(self, account):
        self.account = account
        self.clear_body()
        bar = ttk.Frame(self.body)
        bar.pack(fill="x")
        ttk.Label(bar, text="Account: " + account["username"],
                  font=("Segoe UI", 14, "bold")).pack(side="left", padx=(0, 15))
        self.button(bar, "Refresh", self.refresh)
        self.button(bar, "Sign out", self.logout)
        ttk.Label(self.body, text="Authorized servers (not connected)").pack(anchor="w")
        self.server_tree = self.tree(("name", "region", "protocol"), ("Server", "Region", "Protocol"))
        nav = ttk.Frame(self.body)
        nav.pack(fill="x")
        self.s_prev = self.button(nav, "Previous", lambda: self.change_page("server", -50))
        self.s_next = self.button(nav, "Next", lambda: self.change_page("server", 50))
        ttk.Label(self.body, text="Registered devices (account records only)").pack(anchor="w", pady=(8, 0))
        self.device_tree = self.tree(("id", "platform", "state"), ("Device ID", "Platform", "State"))
        self.device_tree.column("id", width=290)
        nav = ttk.Frame(self.body)
        nav.pack(fill="x")
        self.d_prev = self.button(nav, "Previous", lambda: self.change_page("device", -50))
        self.d_next = self.button(nav, "Next", lambda: self.change_page("device", 50))
        self.enroll = self.button(nav, "Enroll Windows device", self.register_device, accent=True)
        self.refresh()

    def tree(self, columns, headings):
        panel = ttk.Frame(self.body)
        panel.pack(fill="both", expand=True)
        tree = ttk.Treeview(panel, columns=columns, show="headings", height=4,
                            selectmode="none")
        for column, heading in zip(columns, headings):
            tree.heading(column, text=heading)
            tree.column(column, width=140)
        scrollbar = ttk.Scrollbar(panel, command=tree.yview)
        scrollbar.pack(side="right", fill="y")
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(fill="both", expand=True)
        return tree

    def clear_inventory(self):
        if self.account is not None:
            for tree in (self.server_tree, self.device_tree):
                tree.delete(*tree.get_children())
        self.servers_more = self.devices_more = False

    def refresh(self):
        if self.busy or self.closing or self.account is None:
            return
        expected = dict(self.account)
        s_offset, d_offset = self.server_offset, self.device_offset
        self.clear_inventory()

        def read():
            if self.api.me() != expected:
                raise ApiError("Account identity changed")
            return self.api.servers(s_offset), self.api.devices(d_offset)

        self.submit(read, self.display_inventory)

    def display_inventory(self, result):
        (servers, self.servers_more), (devices, self.devices_more) = result
        for row in servers:
            self.server_tree.insert("", "end", iid=row["id"],
                                    values=(row["name"], row["region"], row["protocol"]))
        for row in devices:
            self.device_tree.insert("", "end", iid=row["id"], values=(
                row["id"], row["platform"], "Enabled" if row["enabled"] else "Disabled"))
        self.status.set("Catalog refreshed. No VPN connection is active.")

    def change_page(self, kind, delta):
        if self.busy or self.closing or self.account is None:
            return
        if kind == "server":
            self.server_offset = max(0, min(100000, self.server_offset + delta))
        elif kind == "device":
            self.device_offset = max(0, min(100000, self.device_offset + delta))
        self.refresh()

    def register_device(self):
        if self.busy or self.closing or self.account is None or self.host_platform != "Windows":
            return
        if not messagebox.askyesno("Enroll device",
                                   "Create a new Windows device record? This does not provision VPN keys.",
                                   parent=self.root):
            return
        expected = dict(self.account)

        def enroll():
            if self.api.me() != expected:
                raise ApiError("Account identity changed")
            return self.api.register_device("windows", confirmed=True)

        self.submit(enroll, self.enrolled)

    def enrolled(self, row):
        messagebox.showinfo("Device enrolled", "Device ID: " + row["id"] +
                            "\nNo VPN credential has been provisioned.", parent=self.root)
        self.refresh()

    def update_controls(self):
        enabled = not self.busy and not self.closing
        for widget in self.controls:
            widget.state(["!disabled"] if enabled else ["disabled"])
        if self.account is not None:
            for widget, allowed in ((self.s_prev, self.server_offset > 0),
                                    (self.s_next, self.servers_more and self.server_offset < 100000),
                                    (self.d_prev, self.device_offset > 0),
                                    (self.d_next, self.devices_more and self.device_offset < 100000),
                                    (self.enroll, self.host_platform == "Windows")):
                if not allowed:
                    widget.state(["disabled"])

    def submit(self, operation, done):
        if self.busy or self.closing:
            return
        self.busy = True
        self.status.set("Contacting controller...")
        self.update_controls()

        def run():
            try:
                self.results.put((done, operation(), None))
            except Exception as exc:
                # Best effort session termination; never retain stale catalog.
                try:
                    self.api.logout()
                except Exception:
                    pass
                self.results.put((None, None, str(exc) if isinstance(exc, ApiError)
                                  else "Unexpected client error."))

        self.worker = threading.Thread(target=run, daemon=True)
        self.worker.start()

    def poll(self):
        self.poll_id = None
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
            if error is not None:
                self.show_login()
                self.status.set(error + " Sign in again; refresh before retrying enrollment.")
            else:
                self.update_controls()
                done(value)
            self.update_controls()
        self.poll_id = self.root.after(60, self.poll)

    def logout(self):
        if self.account is not None:
            self.submit(self.api.logout, lambda _: self.show_login())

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

        def run():
            try:
                self.api.logout()
            except Exception:
                pass

        self.worker = threading.Thread(target=run, daemon=True)
        self.worker.start()
        self.status.set("Closing session...")
        self.root.after(60, self.wait_close)

    def wait_close(self):
        if self.worker.is_alive():
            self.root.after(60, self.wait_close)
        else:
            self.worker.join()
            self.worker = None
            self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description="WNT VPN User desktop (development)")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--allow-local-http", action="store_true")
    args = parser.parse_args()
    try:
        api = UserApi(args.origin, allow_local_http=args.allow_local_http)
    except ApiError as exc:
        parser.error(str(exc))
    root = tk.Tk()
    UserWindow(root, api)
    root.mainloop()


if __name__ == "__main__":
    main()
