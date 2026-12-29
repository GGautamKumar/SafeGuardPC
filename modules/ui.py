"""Parent Dashboard. Open it only after the password has been checked."""
import logging
import time
import tkinter as tk
from tkinter import messagebox, ttk

from modules.blocker import DEFAULT_STUDY_SITES, normalize_domain, parse_time
from modules.core import LOG_PATH

IDLE_SECONDS = 300  # closes itself so it is never left open for a child

log = logging.getLogger("safeguard")


class Dashboard(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.config_store = app.config
        self.title("SafeGuardPC - Parent Dashboard")
        self.geometry("620x440")
        self.last_used = time.monotonic()
        for event in ("<Key>", "<Button>", "<Motion>"):
            self.bind(event, self._touch)

        self.status = ttk.Label(self, font=("Segoe UI", 12, "bold"))
        self.status.pack(pady=(10, 4))
        self.toggle = ttk.Button(self, command=self._toggle)
        self.toggle.pack()
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)
        self._sites_tab(tabs)
        self._study_tab(tabs)
        self._log_tab(tabs)
        self._tick()
        self.lift()
        self.focus_force()

    def _touch(self, _event=None):
        self.last_used = time.monotonic()

    def _tick(self):
        if time.monotonic() - self.last_used > IDLE_SECONDS:
            self.destroy()
            return
        on = self.config_store.get("protection_enabled")
        self.status.config(text=f"Protection is {'ON' if on else 'OFF'}")
        self.toggle.config(text="Turn OFF" if on else "Turn ON")
        self.after(1000, self._tick)

    def _toggle(self):
        on = not self.config_store.get("protection_enabled")
        self.config_store.set(protection_enabled=on, pause_until=0)
        log.info("Protection turned %s (dashboard)", "ON" if on else "OFF")
        self.app.icon.icon = self.app._image()
        self.app.icon.title = self.app._title()
        self.app.icon.update_menu()
        self.app.apply_blocks()

    # ---- blocked sites --------------------------------------------------
    def _sites_tab(self, tabs):
        page = ttk.Frame(tabs, padding=10)
        tabs.add(page, text="Blocked sites")
        row = ttk.Frame(page)
        row.pack(fill="x")
        self.site = ttk.Entry(row)
        self.site.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Add", command=self._add).pack(side="left", padx=4)
        ttk.Button(row, text="Remove selected", command=self._remove).pack(side="left")
        self.sites = tk.Listbox(page)
        self.sites.pack(fill="both", expand=True, pady=(8, 0))
        self._show_sites()

    def _show_sites(self):
        self.sites.delete(0, "end")
        for domain in self.config_store.get("blocked_sites") or []:
            self.sites.insert("end", domain)

    def _save_sites(self, sites):
        self.config_store.set(blocked_sites=sorted(sites))
        log.info("Blocked sites updated (%d)", len(sites))
        self._show_sites()
        self.app.apply_blocks()

    def _add(self):
        domain = normalize_domain(self.site.get())
        if not domain:
            messagebox.showerror("SafeGuardPC", "Enter a valid website.", parent=self)
            return
        self.site.delete(0, "end")
        self._save_sites(set(self.config_store.get("blocked_sites") or []) | {domain})

    def _remove(self):
        selected = self.sites.curselection()
        if selected:
            domain = self.sites.get(selected[0])
            self._save_sites(set(self.config_store.get("blocked_sites")) - {domain})

    # ---- study schedule -------------------------------------------------
    def _study_tab(self, tabs):
        page = ttk.Frame(tabs, padding=10)
        tabs.add(page, text="Study schedule")
        data = self.config_store.get("study_schedule") or {}
        self.enabled = tk.BooleanVar(self, value=data.get("enabled", False))
        ttk.Checkbutton(page, text="Enable daily study mode",
                        variable=self.enabled).pack(anchor="w")
        self.start = self._field(page, "Start (HH:MM)", data.get("start", "17:00"))
        self.end = self._field(page, "End (HH:MM)", data.get("end", "20:00"))
        self.study_sites = self._field(page, "Sites to block (comma separated)",
                                       ", ".join(data.get("sites") or DEFAULT_STUDY_SITES))
        ttk.Button(page, text="Save", command=self._save_study).pack(anchor="w", pady=10)

    def _field(self, page, label, value):
        ttk.Label(page, text=label).pack(anchor="w", pady=(8, 0))
        entry = ttk.Entry(page)
        entry.insert(0, value)
        entry.pack(fill="x")
        return entry

    def _save_study(self):
        try:
            start = parse_time(self.start.get()).strftime("%H:%M")
            end = parse_time(self.end.get()).strftime("%H:%M")
            if start == end:
                raise ValueError
        except ValueError:
            messagebox.showerror("SafeGuardPC", "Use two different HH:MM times.", parent=self)
            return
        sites = [d for d in map(normalize_domain, self.study_sites.get().split(",")) if d]
        self.config_store.set(study_schedule={
            "enabled": self.enabled.get(), "start": start, "end": end, "sites": sites})
        log.info("Study schedule saved (dashboard)")
        self.app.apply_blocks()
        messagebox.showinfo("SafeGuardPC", "Saved.", parent=self)

    # ---- activity log ---------------------------------------------------
    def _log_tab(self, tabs):
        page = ttk.Frame(tabs, padding=10)
        tabs.add(page, text="Activity log")
        ttk.Button(page, text="Refresh", command=self._load_log).pack(anchor="e")
        self.log_box = tk.Text(page, wrap="none", state="disabled")
        self.log_box.pack(fill="both", expand=True, pady=(6, 0))
        self._load_log()

    def _load_log(self):
        try:
            lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
            text = "\n".join(lines[-300:])
        except OSError as exc:
            text = f"Cannot read log: {exc}"
        self.log_box.config(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.insert("end", text)
        self.log_box.see("end")
        self.log_box.config(state="disabled")