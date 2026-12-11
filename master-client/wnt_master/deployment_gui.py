"""Local deployment plan editor; no SSH credentials or remote mutations."""
import re
import tkinter as tk
from tkinter import ttk

from .deployment_plan import PROFILES, RECOMMENDED, review_plan


def _integer(text):
    return int(text) if re.fullmatch(r"[0-9]{1,5}", text) else None


class PlanEditor(ttk.Frame):
    def __init__(self, parent, *, inventory=None, host_label=None, ssh_port=22):
        super().__init__(parent, padding=12)
        self._updating = False
        self.inventory = inventory
        self.initial_ssh_port = ssh_port
        self.selected = {}
        self.ports = {}
        self.entries = {}
        self.ssh_port = tk.StringVar(value=str(ssh_port))
        ttk.Label(self, text="Protocol deployment — compatibility review",
                  font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(self, text="Initial rollout: up to three profiles. One variant per family. "
                  "No VPS changes are made here.", wraplength=850).pack(anchor="w", pady=6)
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Administrative SSH port").pack(side="left")
        ssh_entry = ttk.Entry(top, width=7, textvariable=self.ssh_port)
        ssh_entry.pack(side="left", padx=8)
        if inventory is not None:
            ssh_entry.state(["readonly"])
            facts = inventory.facts
            ttk.Label(self, text=(f"SSH snapshot: {host_label} | "
                f"{facts.available_ram_mib} MiB available RAM, "
                f"{facts.available_disk_mib} MiB disk, {facts.cpu_count} CPU, "
                f"{inventory.container_count} Docker containers. Snapshot only."),
                wraplength=850).pack(anchor="w", pady=4)
        ttk.Button(top, text="Recommended selection",
                   command=self.reset_recommended).pack(side="right")
        table = ttk.Frame(self)
        table.pack(fill="x", pady=6)
        table.columnconfigure(0, weight=1)
        table.columnconfigure(2, weight=1)
        half = (len(PROFILES) + 1) // 2
        for index, profile in enumerate(PROFILES):
            row, col = index % half, 2 * (index // half)
            selected = tk.BooleanVar(value=profile.id in RECOMMENDED)
            port = tk.StringVar(value=str(profile.listeners[0][1]))
            self.selected[profile.id] = selected
            self.ports[profile.id] = port
            transports = "+".join(sorted({t.upper() for t, _ in profile.listeners}))
            suffix = " (UDP 500+4500)" if profile.id == "ikev2" else " (" + transports + ")"
            ttk.Checkbutton(table, text=profile.label + suffix,
                            variable=selected).grid(row=row, column=col, sticky="w")
            entry = ttk.Entry(table, width=7, textvariable=port)
            entry.grid(row=row, column=col + 1, sticky="e", padx=(3, 10), pady=1)
            self.entries[profile.id] = entry
        self.summary = tk.StringVar()
        ttk.Label(self, textvariable=self.summary, wraplength=850).pack(anchor="w", pady=4)
        detail = ttk.Frame(self)
        detail.pack(fill="both", expand=True)
        self.feedback = tk.Text(detail, height=8, width=90, wrap="word",
                                state="disabled", font=("Consolas", 10))
        scroll = ttk.Scrollbar(detail, command=self.feedback.yview)
        self.feedback.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.feedback.pack(fill="both", expand=True)
        # No executor is connected. A valid preview must never imply readiness.
        self.deploy_button = ttk.Button(self, text="Deploy — verification required",
                                       state="disabled")
        self.deploy_button.pack(anchor="e", pady=(8, 0))
        for var in (self.ssh_port, *self.selected.values(), *self.ports.values()):
            var.trace_add("write", self.recompute)
        self.recompute()

    def reset_recommended(self):
        self._updating = True
        try:
            self.ssh_port.set(str(self.initial_ssh_port))
            for profile in PROFILES:
                self.selected[profile.id].set(profile.id in RECOMMENDED)
                self.ports[profile.id].set(str(profile.listeners[0][1]))
        finally:
            self._updating = False
        self.recompute()

    def recompute(self, *_):
        if self._updating:
            return
        selection = []
        for profile in PROFILES:
            enabled = self.selected[profile.id].get()
            editable = enabled and len({p for _, p in profile.listeners}) == 1
            self.entries[profile.id].state(["!disabled"] if editable else ["disabled"])
            if enabled:
                selection.append({"profile": profile.id, "port": _integer(self.ports[profile.id].get())})
        self.review = review_plan(selection, ssh_port=_integer(self.ssh_port.get()),
                                  host=self.inventory.facts if self.inventory else None)
        self.summary.set(
            ("Plan preview valid; deployment still blocked." if self.review.valid
             else "Invalid plan — resolve all conflicts.") +
            f" Provisional budget: {self.review.ram_budget_mib} MiB RAM, "
            f"{self.review.disk_budget_mib} MiB disk, {self.review.min_cpus} vCPU.")
        lines = ["BLOCK: " + error for error in self.review.errors]
        lines.extend("PENDING: " + item for item in self.review.pending)
        self.feedback.configure(state="normal")
        self.feedback.delete("1.0", tk.END)
        self.feedback.insert("1.0", "\n".join(lines))
        self.feedback.configure(state="disabled")
        # Never enable an installation button in this read-only planning module.
        self.deploy_button.state(["disabled"])
