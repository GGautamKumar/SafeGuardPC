"""Parent Dashboard (CustomTkinter). Open only after the password check."""
import csv
import logging
import textwrap
import time
from tkinter import filedialog, messagebox

import customtkinter as ctk
from PIL import Image, ImageDraw, ImageFont

from modules.blocker import DEFAULT_STUDY_SITES, normalize_domain, parse_time
from modules.core import LOG_PATH

IDLE_SECONDS = 300

log = logging.getLogger("safeguard")

WORDS = {  # English: Hindi
    "Protection is ON": "सुरक्षा चालू है",
    "Protection is OFF": "सुरक्षा बंद है",
    "Turn ON": "चालू करें",
    "Turn OFF": "बंद करें",
    "Home": "होम",
    "Sites": "वेबसाइट",
    "Study": "पढ़ाई",
    "Log": "रिकॉर्ड",
    "Child Mode": "बच्चा मोड",
    "Senior Mode": "बुज़ुर्ग मोड",
    "Dark / Light": "डार्क / लाइट",
    "Blocked websites (one per line)": "ब्लॉक वेबसाइट (हर लाइन में एक)",
    "Enable daily study mode": "रोज़ पढ़ाई मोड चालू करें",
    "Start (HH:MM)": "शुरू (HH:MM)",
    "End (HH:MM)": "अंत (HH:MM)",
    "Save": "सेव करें",
    "Saved.": "सेव हो गया।",
    "Refresh": "दोबारा लोड करें",
    "Export CSV": "CSV निकालें",
    "Export PDF": "PDF निकालें",
    "Invalid website or time.": "वेबसाइट या समय गलत है।",
}


def profile_settings(name: str, study: dict) -> dict:
    """Config changes for a one-click profile."""
    child = name == "child"
    return {
        "profile": name,
        "safesearch": True,
        "block_incognito": child,
        "eye_break_minutes": 45 if child else 0,
        "study_schedule": {
            "enabled": child,
            "start": study.get("start", "17:00"),
            "end": study.get("end", "20:00"),
            "sites": study.get("sites") or list(DEFAULT_STUDY_SITES),
        },
    }


def read_log() -> list:
    try:
        return LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []


def export_csv(lines: list, path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Time", "Level", "Event"])
        for line in lines:
            parts = line.split(" | ", 2)
            writer.writerow(parts if len(parts) == 3 else ["", "", line])


def export_pdf(lines: list, path: str) -> None:
    """Draws the text onto A4 pages with Pillow, so no extra library is needed."""
    try:
        font = ImageFont.truetype("arial.ttf", 18)
    except OSError:
        font = ImageFont.load_default()
    rows = [part for line in lines for part in (textwrap.wrap(line, 100) or [""])]
    pages = []
    for start in range(0, max(len(rows), 1), 60):
        page = Image.new("RGB", (1240, 1754), "white")
        draw = ImageDraw.Draw(page)
        draw.text((80, 60), "SafeGuardPC activity report", fill="black", font=font)
        for number, row in enumerate(rows[start:start + 60]):
            draw.text((80, 120 + number * 26), row, fill="black", font=font)
        pages.append(page)
    pages[0].save(path, "PDF", resolution=150, save_all=True, append_images=pages[1:])


class Dashboard(ctk.CTkToplevel):
    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.store = app.config
        self.lang = self.store.get("language") or "hi"
        ctk.set_appearance_mode(self.store.get("theme") or "light")
        self.title("SafeGuardPC")
        self.geometry("680x500")
        self.last_used = time.monotonic()
        for event in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(event, self._touch, add="+")
        self._build()
        self._tick()
        self.after(300, self._bring_front)

    def _w(self, text: str) -> str:
        return WORDS.get(text, text) if self.lang == "hi" else text

    def _touch(self, _event=None):
        self.last_used = time.monotonic()

    def _bring_front(self):
        self.lift()
        self.focus_force()

    def _button(self, parent, text, command, **pack):
        button = ctk.CTkButton(parent, text=self._w(text), command=command)
        button.pack(**(pack or {"pady": 6}))
        return button

    def _build(self):
        self.status = ctk.CTkLabel(self, font=("Nirmala UI", 20, "bold"))
        self.status.pack(pady=(12, 4))
        tabs = ctk.CTkTabview(self)
        tabs.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        home, sites, study, logs = (tabs.add(self._w(n))
                                    for n in ("Home", "Sites", "Study", "Log"))

        self.toggle = self._button(home, "Turn OFF", self._toggle)
        self._button(home, "Child Mode", lambda: self._profile("child"))
        self._button(home, "Senior Mode", lambda: self._profile("senior"))
        self._button(home, "Dark / Light", self._theme)
        self.language = ctk.CTkSegmentedButton(home, values=["हिन्दी", "English"],
                                               command=self._language)
        self.language.set("हिन्दी" if self.lang == "hi" else "English")
        self.language.pack(pady=6)

        ctk.CTkLabel(sites, text=self._w("Blocked websites (one per line)")).pack()
        self.sites = ctk.CTkTextbox(sites)
        self.sites.pack(fill="both", expand=True, padx=8)
        self.sites.insert("end", "\n".join(self.store.get("blocked_sites") or []))
        self._button(sites, "Save", self._save_sites)

        data = self.store.get("study_schedule") or {}
        self.enabled = ctk.BooleanVar(self, value=data.get("enabled", False))
        ctk.CTkCheckBox(study, text=self._w("Enable daily study mode"),
                        variable=self.enabled).pack(pady=10)
        self.start = self._field(study, "Start (HH:MM)", data.get("start", "17:00"))
        self.end = self._field(study, "End (HH:MM)", data.get("end", "20:00"))
        self._button(study, "Save", self._save_study, pady=12)

        row = ctk.CTkFrame(logs, fg_color="transparent")
        row.pack()
        for text, command in (("Refresh", self._load_log),
                              ("Export CSV", lambda: self._export(".csv", export_csv)),
                              ("Export PDF", lambda: self._export(".pdf", export_pdf))):
            self._button(row, text, command, side="left", padx=4)
        self.log_box = ctk.CTkTextbox(logs, wrap="none")
        self.log_box.pack(fill="both", expand=True, padx=8, pady=8)
        self._load_log()

    def _field(self, parent, label, value):
        ctk.CTkLabel(parent, text=self._w(label)).pack()
        entry = ctk.CTkEntry(parent, width=120)
        entry.insert(0, value)
        entry.pack()
        return entry

    def _tick(self):
        if not self.winfo_exists():
            return
        if time.monotonic() - self.last_used > IDLE_SECONDS:
            self.destroy()
            return
        on = self.store.get("protection_enabled")
        self.status.configure(text=self._w(f"Protection is {'ON' if on else 'OFF'}"))
        self.toggle.configure(text=self._w("Turn OFF" if on else "Turn ON"))
        self.after(1000, self._tick)

    def _apply(self, message: str):
        log.info(message)
        self.app.refresh_tray()
        self.app.apply_blocks()

    def _reload(self):
        self.destroy()
        self.app.dashboard = Dashboard(self.app)

    def _toggle(self):
        on = not self.store.get("protection_enabled")
        self.store.set(protection_enabled=on, pause_until=0)
        self._apply(f"Protection turned {'ON' if on else 'OFF'} (dashboard)")

    def _profile(self, name: str):
        self.store.set(protection_enabled=True, pause_until=0,
                       **profile_settings(name, self.store.get("study_schedule") or {}))
        self._apply(f"Profile applied: {name}")
        self._reload()

    def _theme(self):
        theme = "light" if ctk.get_appearance_mode() == "Dark" else "dark"
        self.store.set(theme=theme)
        ctk.set_appearance_mode(theme)

    def _language(self, choice: str):
        self.store.set(language="hi" if choice == "हिन्दी" else "en")
        self.after(50, self._reload)

    def _error(self):
        messagebox.showerror("SafeGuardPC", self._w("Invalid website or time."), parent=self)

    def _save_sites(self):
        entered = self.sites.get("1.0", "end").split()
        domains = [normalize_domain(item) for item in entered]
        if None in domains:
            self._error()
            return
        self.store.set(blocked_sites=sorted(set(domains)))
        self._apply("Blocked sites updated (dashboard)")
        messagebox.showinfo("SafeGuardPC", self._w("Saved."), parent=self)

    def _save_study(self):
        try:
            start = parse_time(self.start.get()).strftime("%H:%M")
            end = parse_time(self.end.get()).strftime("%H:%M")
            if start == end:
                raise ValueError
        except ValueError:
            self._error()
            return
        old = self.store.get("study_schedule") or {}
        self.store.set(study_schedule={
            "enabled": self.enabled.get(), "start": start, "end": end,
            "sites": old.get("sites") or list(DEFAULT_STUDY_SITES)})
        self._apply("Study schedule saved (dashboard)")
        messagebox.showinfo("SafeGuardPC", self._w("Saved."), parent=self)

    def _load_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.insert("end", "\n".join(read_log()[-300:]))
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _export(self, extension: str, writer):
        path = filedialog.asksaveasfilename(
            parent=self, defaultextension=extension,
            initialfile=f"safeguard_report{extension}",
            filetypes=[(extension[1:].upper(), f"*{extension}")])
        self._touch()
        if not path:
            return
        try:
            writer(read_log(), path)
            log.info("Report exported (%s)", extension)
        except OSError as exc:
            messagebox.showerror("SafeGuardPC", str(exc), parent=self)