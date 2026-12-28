"""Payment Guard: watches browser titles and locks the screen on payment pages."""
import logging
import re
import sys
import threading
import time
import tkinter as tk

import psutil

from modules.locales import t

if sys.platform == "win32":
    import win32api
    import win32con
    import win32gui
    import win32process

KEYWORDS = ["checkout", "payment", "razorpay", "paytm", "upi", "netbanking", "card", "भुगतान"]
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"}
SCAN_SECONDS = 1
COOLING_SECONDS = 10
ALLOW_SECONDS = 300  # after approval, the same window stays open this long

log = logging.getLogger("safeguard")


def find_keyword(title: str):
    """Whole words only, so 'discard' or 'cardboard' do not match 'card'."""
    for word in KEYWORDS:
        if re.search(rf"\b{word}s?\b", title, re.IGNORECASE):
            return word
    return None


class PaymentGuard:
    def __init__(self, config, events):
        self.config = config
        self.events = events  # main-thread queue
        self.pending = None   # (hwnd, keyword) waiting for the overlay
        self.allowed = {}     # hwnd -> expiry time

    def scan(self) -> None:
        if self.pending or not self.config.get("protection_enabled"):
            return
        hwnd = win32gui.GetForegroundWindow()
        keyword = find_keyword(win32gui.GetWindowText(hwnd))
        if not keyword or time.monotonic() < self.allowed.get(hwnd, 0):
            return
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        if psutil.Process(pid).name().lower() not in BROWSERS:
            return
        self.pending = (hwnd, keyword)
        self.events.put("payment")

    def run(self, stop_event: threading.Event) -> None:
        if sys.platform != "win32":
            return
        while not stop_event.is_set():
            try:
                self.scan()
            except psutil.Error:
                pass  # process closed while we were looking at it
            except Exception:
                log.exception("Payment guard error")
            stop_event.wait(SCAN_SECONDS)

    def handle(self, root, check_password) -> None:
        """Main thread only: show the overlay and act on the result."""
        if not self.pending:
            return
        hwnd, keyword = self.pending
        try:
            if not self.config.get("protection_enabled"):
                return
            log.warning("Payment page detected (keyword: %s)", keyword)
            overlay = LockOverlay(root, check_password,
                                  self.config.get("language") or "hi")
            root.wait_window(overlay)
            if overlay.approved:
                self.allowed[hwnd] = time.monotonic() + ALLOW_SECONDS
                log.info("Payment unlocked by parent (keyword: %s)", keyword)
            else:
                log.info("Payment cancelled, browser minimized")
                win32gui.ShowWindow(hwnd, win32con.SW_MINIMIZE)
        finally:
            self.pending = None


class LockOverlay(tk.Toplevel):
    """Covers all monitors. Password box unlocks after the countdown."""

    def __init__(self, root, check_password, lang="hi"):
        super().__init__(root)
        self.approved = False
        self.lang = lang
        self.check_password = check_password
        self.remaining = COOLING_SECONDS

        metric = win32api.GetSystemMetrics
        x, y, width, height = metric(76), metric(77), metric(78), metric(79)
        self.overrideredirect(True)
        self.geometry(f"{width}x{height}+{x}+{y}")
        self.configure(bg="#111827")
        self.attributes("-topmost", True)
        self.protocol("WM_DELETE_WINDOW", lambda: None)  # block Alt+F4

        box = tk.Frame(self, bg="white", padx=40, pady=30)
        box.place(x=metric(0) // 2 - x, y=metric(1) // 2 - y, anchor="center")
        tk.Label(box, text=t("pay_title", lang), bg="white",
                 font=("Nirmala UI", 18, "bold")).pack()
        tk.Label(box, bg="white", wraplength=360, font=("Nirmala UI", 11),
                 text=t("pay_warning", lang)).pack(pady=10)
        self.status = tk.Label(box, bg="white", fg="#b91c1c")
        self.status.pack()
        self.entry = tk.Entry(box, show="*", width=30, state="disabled")
        self.entry.pack(pady=8)
        self.button = tk.Button(box, text=t("pay_unlock", lang), width=24,
                                state="disabled", command=self._unlock)
        self.button.pack()
        tk.Button(box, text=t("pay_cancel", lang), width=24,
                  command=self.destroy).pack(pady=(8, 0))
        self.bind("<Return>", lambda _e: self._unlock())
        self._countdown()
        self._stay_on_top()

    def _countdown(self):
        if self.remaining > 0:
            self.status.config(text=t("pay_wait", self.lang, seconds=self.remaining))
            self.remaining -= 1
            self.after(1000, self._countdown)
            return
        self.status.config(text=t("pay_enter", self.lang))
        self.entry.config(state="normal")
        self.button.config(state="normal")
        self.focus_force()
        self.entry.focus_set()

    def _stay_on_top(self):
        self.lift()
        self.after(500, self._stay_on_top)

    def _unlock(self):
        if self.remaining > 0 or str(self.button["state"]) == "disabled":
            return
        ok, _message = self.check_password(self.entry.get(), "unlock payment")
        if ok:
            self.approved = True
            self.destroy()
        else:
            self.entry.delete(0, "end")
            self.status.config(text=t("pay_wrong", self.lang))