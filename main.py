"""SafeGuardPC: tray icon, parent authentication and background loop.

Threading rule: Tkinter runs ONLY on the main thread. Other threads (tray,
and later monitors) put events into a queue that the main thread reads.
"""
import ctypes
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox

import pystray
from PIL import Image, ImageDraw

from modules import tamper_guard
from modules.blocker import (DEFAULT_STUDY_SITES, Blocker, is_admin,
                             normalize_domain, parse_time)
from modules.core import Config, ConfigError, ICON_PATH, setup_logger
from modules.locales import t
from modules.payment_guard import PaymentGuard
from modules.scam_shield import ScamGuard, ScamShield
from modules.ui import Dashboard

APP_NAME = "SafeGuardPC"
MIN_PASSWORD_LENGTH = 6
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 60

log = setup_logger()


def already_running() -> bool:
    """Allow only one instance (Windows named mutex)."""
    if sys.platform != "win32":
        return False
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    # The handle stays open until the process exits, which is what we want.
    kernel32.CreateMutexW(None, False, "Global\\SafeGuardPC_Mutex")
    return ctypes.get_last_error() in (5, 183)  # access denied / already exists


class PasswordDialog(tk.Toplevel):
    """Modal, always-on-top password box. result is None if cancelled."""

    def __init__(self, root, prompt: str, confirm: bool = False):
        super().__init__(root)
        self.result = None
        self.confirm = confirm
        self.title(APP_NAME)
        self.resizable(False, False)
        self.attributes("-topmost", True)

        frame = tk.Frame(self, padx=24, pady=18)
        frame.pack()
        tk.Label(frame, text=prompt, wraplength=280).pack(pady=(0, 8))
        self.entry = tk.Entry(frame, show="*", width=30)
        self.entry.pack()
        self.entry2 = None
        if confirm:
            tk.Label(frame, text="Confirm password").pack(pady=(8, 0))
            self.entry2 = tk.Entry(frame, show="*", width=30)
            self.entry2.pack()
        self.error = tk.Label(frame, fg="red", wraplength=280)
        self.error.pack(pady=4)
        tk.Button(frame, text="OK", width=10, command=self._ok).pack(side="left", padx=20)
        tk.Button(frame, text="Cancel", width=10, command=self.destroy).pack(side="right", padx=20)

        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.update_idletasks()
        x = (self.winfo_screenwidth() - self.winfo_reqwidth()) // 2
        y = (self.winfo_screenheight() - self.winfo_reqheight()) // 3
        self.geometry(f"+{x}+{y}")
        try:
            self.wait_visibility()
            self.grab_set()
        except tk.TclError:
            log.warning("Could not grab focus for password dialog")
        self.lift()
        self.focus_force()
        self.entry.focus_set()

    def _ok(self):
        password = self.entry.get()
        if self.confirm:
            if len(password) < MIN_PASSWORD_LENGTH:
                self.error.config(text=f"Use at least {MIN_PASSWORD_LENGTH} characters.")
                return
            if password != self.entry2.get():
                self.error.config(text="Passwords do not match.")
                return
        self.result = password
        self.destroy()


class InputDialog(tk.Toplevel):
    """Always-on-top single line text box. result is None if cancelled."""

    def __init__(self, root, prompt: str, initial: str = ""):
        super().__init__(root)
        self.result = None
        self.title(APP_NAME)
        self.attributes("-topmost", True)
        tk.Label(self, text=prompt, wraplength=320, justify="left").pack(padx=20, pady=(16, 8))
        self.entry = tk.Entry(self, width=40)
        self.entry.insert(0, initial)
        self.entry.pack(padx=20)
        tk.Button(self, text="OK", width=10, command=self._ok).pack(pady=12)
        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.lift()
        self.focus_force()
        self.entry.focus_set()

    def _ok(self):
        self.result = self.entry.get().strip()
        self.destroy()


class SafeGuardApp:
    def __init__(self, root: tk.Tk, config: Config):
        self.root = root
        self.config = config
        self.events: "queue.Queue[str]" = queue.Queue()
        self.stop_event = threading.Event()
        self.dialog_open = False
        self.failed_attempts = 0
        self.locked_until = 0.0
        self.icon = None
        self.dashboard = None
        self.blocker = Blocker(config, events=self.events)
        self.payment_guard = PaymentGuard(config, self.events)
        self.scam_shield = ScamShield(config, self.events)
        self.scam_guard = ScamGuard(config, self.events)

    # ---- authentication -------------------------------------------------
    def first_time_setup(self) -> bool:
        if self.config.has_password():
            return True
        dialog = PasswordDialog(self.root, "Create a Parent Master Password", confirm=True)
        self.root.wait_window(dialog)
        if dialog.result is None:
            log.warning("First-time setup cancelled")
            return False
        self.config.set_password(dialog.result)
        log.info("Parent password created")
        return True

    def check_password(self, password: str, action: str):
        """Return (ok, error message). Shared by dialogs and payment lock."""
        remaining = int(self.locked_until - time.monotonic())
        if remaining > 0:
            return False, f"Too many wrong attempts. Wait {remaining}s."
        if self.config.verify_password(password):
            self.failed_attempts = 0
            return True, ""
        self.failed_attempts += 1
        log.warning("FAILED PASSWORD (%s), attempt %d", action, self.failed_attempts)
        if self.failed_attempts == 3 and self.config.get("screenshot_alerts"):
            tamper_guard.take_screenshot()
        if self.failed_attempts >= MAX_ATTEMPTS:
            self.failed_attempts = 0
            self.locked_until = time.monotonic() + LOCKOUT_SECONDS
            log.warning("Password entry locked for %ds", LOCKOUT_SECONDS)
        return False, "Wrong password."

    def authenticate(self, action: str) -> bool:
        dialog = PasswordDialog(self.root, f"Parent password required to {action}")
        self.root.wait_window(dialog)
        if dialog.result is None:
            return False
        ok, message = self.check_password(dialog.result, action)
        if not ok:
            messagebox.showerror(APP_NAME, message)
        return ok

    # ---- tray (runs on its own thread) ----------------------------------
    def _image(self) -> Image.Image:
        enabled = self.config.get("protection_enabled")
        try:
            image = Image.open(ICON_PATH).convert("RGBA")
        except OSError:
            image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            ImageDraw.Draw(image).polygon(
                [(32, 2), (60, 12), (54, 46), (32, 62), (10, 46), (4, 12)],
                fill=(30, 130, 76, 255))
        return image if enabled else image.convert("LA").convert("RGBA")  # grey = OFF

    def _title(self) -> str:
        state = "ON" if self.config.get("protection_enabled") else "OFF"
        return f"{APP_NAME} - Protection {state}"

    def start_tray(self):
        def item(text, event, **options):
            return pystray.MenuItem(
                text, lambda _icon, _item: self.events.put(event), **options)

        menu = pystray.Menu(
            pystray.MenuItem(lambda _i: self._title(), None, enabled=False),
            item(lambda _i: "Turn Protection OFF" if self.config.get("protection_enabled")
                 else "Turn Protection ON", "toggle"),
            item("Open Dashboard", "dashboard", default=True),
            item("Block a website...", "block"),
            item("Unblock a website...", "unblock"),
            item("Study schedule...", "study"),
            item("Language / भाषा", "language"),
            item("Pause for 15 minutes", "pause"),
            item("Exit", "exit"),
        )
        self.icon = pystray.Icon(APP_NAME, self._image(), self._title(), menu)
        threading.Thread(target=self.icon.run, daemon=True, name="tray").start()

    def refresh_tray(self):
        self.icon.icon = self._image()
        self.icon.title = self._title()
        self.icon.update_menu()

    # ---- main-thread event loop -----------------------------------------
    def process_events(self):
        self.root.after(200, self.process_events)  # reschedule first
        self.check_pause()
        if self.dialog_open:
            return
        try:
            event = self.events.get_nowait()
        except queue.Empty:
            return
        self.dialog_open = True
        try:
            if event == "toggle":
                self.toggle_protection()
            elif event in ("block", "unblock"):
                self.edit_sites(event)
            elif event == "study":
                self.edit_schedule()
            elif event == "payment":
                self.payment_guard.handle(self.root, self.check_password)
            elif event == "scam":
                self.scam_shield.handle(self.authenticate)
            elif event == "dashboard":
                self.open_dashboard()
            elif event == "language":
                new = "en" if (self.config.get("language") or "hi") == "hi" else "hi"
                self.config.set(language=new)
            elif event.startswith("notice:"):
                self.show_notice(*event.split(":", 2)[1:])
            elif event.startswith("remote:"):
                self.scam_guard.handle_remote(event.split(":", 1)[1], self.authenticate)
            elif event == "pause":
                self.pause_protection()
            elif event == "exit":
                self.exit_app()
        except Exception:
            log.exception("Error while handling '%s'", event)
            messagebox.showerror(APP_NAME, "Something went wrong. See activity.log.")
        finally:
            self.dialog_open = False

    # ---- protection on / off / pause ------------------------------------
    def toggle_protection(self):
        enabled = self.config.get("protection_enabled")
        if not self.authenticate(f"turn protection {'OFF' if enabled else 'ON'}"):
            return
        self.config.set(protection_enabled=not enabled, pause_until=0)
        log.info("Protection turned %s", "OFF" if enabled else "ON")
        self.refresh_tray()
        self.apply_blocks()

    def pause_protection(self):
        if not self.config.get("protection_enabled"):
            return
        if not self.authenticate("pause protection for 15 minutes"):
            return
        self.config.set(protection_enabled=False, pause_until=time.time() + 900)
        log.info("Protection paused for 15 minutes")
        self.refresh_tray()
        self.apply_blocks()

    def check_pause(self):
        until = self.config.get("pause_until") or 0
        if until and time.time() >= until:
            self.config.set(protection_enabled=True, pause_until=0)
            log.info("Pause ended, protection ON")
            self.refresh_tray()

    # ---- website blocker ------------------------------------------------
    def ask(self, prompt: str, initial: str = ""):
        dialog = InputDialog(self.root, prompt, initial)
        self.root.wait_window(dialog)
        return dialog.result

    def apply_blocks(self):
        if not self.blocker.sync():
            messagebox.showerror(
                APP_NAME, "Could not update the hosts file. Run as Administrator "
                "and check that antivirus is not protecting the file.")

    def edit_sites(self, action: str):
        if not self.authenticate(f"{action} a website"):
            return
        sites = self.config.get("blocked_sites") or []
        current = ", ".join(sites) or "none"
        text = self.ask(f"Website to {action} (e.g. example.com)\n\nBlocked now: {current}")
        if not text:
            return
        domain = normalize_domain(text)
        if not domain or (action == "unblock" and domain not in sites):
            messagebox.showerror(APP_NAME, "Invalid or unknown website.")
            return
        updated = set(sites) | {domain} if action == "block" else set(sites) - {domain}
        self.config.set(blocked_sites=sorted(updated))
        log.info("Website %sed: %s", action, domain)
        self.apply_blocks()

    def edit_schedule(self):
        if not self.authenticate("change the study schedule"):
            return
        schedule = self.config.get("study_schedule") or {}
        initial = (f"{schedule.get('start', '17:00')}-{schedule.get('end', '20:00')}"
                   if schedule.get("enabled") else "off")
        text = self.ask("Daily study hours in 24h format (17:00-20:00), or 'off'", initial)
        if not text:
            return
        if text.lower() == "off":
            schedule["enabled"] = False
        else:
            try:
                start, end = (parse_time(part).strftime("%H:%M") for part in text.split("-"))
                if start == end:
                    raise ValueError("start equals end")
            except ValueError:
                messagebox.showerror(APP_NAME, "Use the format 17:00-20:00")
                return
            schedule.update(enabled=True, start=start, end=end,
                            sites=schedule.get("sites") or list(DEFAULT_STUDY_SITES))
        self.config.set(study_schedule=schedule)
        log.info("Study schedule set to %s", text)
        self.apply_blocks()

    # ---- dashboard and notices ------------------------------------------
    def open_dashboard(self):
        if not self.authenticate("open the dashboard"):
            return
        if self.dashboard and self.dashboard.winfo_exists():
            self.dashboard.destroy()  # reopen with fresh data
        self.dashboard = Dashboard(self)

    def show_notice(self, key: str, name: str):
        """Small popup that closes itself, so it never blocks other alerts."""
        box = tk.Toplevel(self.root)
        box.title(APP_NAME)
        box.attributes("-topmost", True)
        tk.Label(box, text=t(key, self.config.get("language") or "hi", name=name),
                 wraplength=340, font=("Nirmala UI", 12), padx=24, pady=24).pack()
        box.after(20000, box.destroy)

    def exit_app(self):
        if not self.authenticate("exit"):
            return
        log.info("Application exited by parent")
        self.stop_event.set()  # background threads watch this
        self.blocker.clear()
        tamper_guard.restore(self.config)
        self.icon.stop()
        self.root.quit()


def main():
    root = tk.Tk()
    root.withdraw()  # no main window; tray only
    try:
        if already_running():
            messagebox.showinfo(APP_NAME, "SafeGuardPC is already running (check the tray).")
            return
        app = SafeGuardApp(root, Config())
        if not app.first_time_setup():
            return
        app.start_tray()
        if not is_admin():
            log.warning("Not running as Administrator: website blocking will fail")
            messagebox.showwarning(APP_NAME, "Run as Administrator to block websites.")

        workers = [
            ("blocker", app.blocker.run, (app.stop_event,)),
            ("payment", app.payment_guard.run, (app.stop_event,)),
            ("scam", app.scam_shield.run, (app.stop_event,)),
            ("tamper", tamper_guard.run, (app.config, app.stop_event, app.events)),
            ("scamguard", app.scam_guard.run, (app.stop_event,)),
        ]
        for name, target, args in workers:
            threading.Thread(target=target, args=args, daemon=True, name=name).start()

        log.info("Application started")
        app.process_events()
        root.mainloop()
    except ConfigError as exc:
        log.error("%s", exc)
        messagebox.showerror(APP_NAME, f"{exc}\n\nAn administrator must repair or delete it.")
    except Exception as exc:
        log.exception("Fatal error")
        messagebox.showerror(APP_NAME, f"Fatal error: {exc}")
    finally:
        root.destroy()


def verify_uninstall() -> int:
    """Exit code 0 lets the uninstaller continue."""
    root = tk.Tk()
    root.withdraw()
    try:
        app = SafeGuardApp(root, Config())
        if not app.config.has_password() or app.authenticate("uninstall SafeGuardPC"):
            log.info("Uninstall approved")
            return 0
        return 1
    except Exception:
        log.exception("Uninstall check failed")
        return 1
    finally:
        root.destroy()


if __name__ == "__main__":
    if "--verify" in sys.argv:
        sys.exit(verify_uninstall())
    elif "--cleanup" in sys.argv:
        config = Config()
        Blocker(config).clear()
        tamper_guard.restore(config)
    else:
        main()