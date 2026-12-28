"""Scam Shield: holds new executables in Downloads until a parent approves."""
import logging
import queue
import threading
import re
import subprocess
import sys
import time
from difflib import SequenceMatcher

import psutil
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

SUSPICIOUS = {".exe", ".msi", ".bat", ".cmd", ".scr", ".ps1", ".vbs"}
HOLD_SUFFIX = ".sgblocked"  # Windows cannot run a file with this ending

log = logging.getLogger("safeguard")


def free_path(path: Path) -> Path:
    """Return path, or 'name (1).ext' and so on if it is already taken."""
    candidate, number = path, 1
    while candidate.exists():
        candidate = path.with_name(f"{path.stem} ({number}){path.suffix}")
        number += 1
    return candidate


class ScamShield(FileSystemEventHandler):
    def __init__(self, config, events, folder: Path = None):
        self.config = config
        self.events = events  # main-thread queue
        self.folder = Path(folder or config.get("downloads_dir") or Path.home() / "Downloads")
        self.seen = queue.Queue()  # paths reported by watchdog
        self.held = queue.Queue()  # (held path, original path) awaiting a parent
        self.waiting = {}          # path -> last size
        self.allowed = {}          # path -> modified time of an approved file

    # ---- watchdog callbacks (keep them tiny) ----------------------------
    def on_created(self, event):
        if not event.is_directory:
            self.seen.put(Path(event.src_path))

    def on_moved(self, event):  # browsers rename .crdownload/.part when done
        if not event.is_directory:
            self.seen.put(Path(event.dest_path))

    # ---- worker ---------------------------------------------------------
    def check(self) -> None:
        while not self.seen.empty():
            path = self.seen.get()
            if path.suffix.lower() in SUSPICIOUS and self.config.get("protection_enabled"):
                self.waiting.setdefault(path, -1)
        for path, last_size in list(self.waiting.items()):
            try:
                info = path.stat()
                if self.allowed.get(path) == info.st_mtime_ns:
                    del self.waiting[path]
                    continue
                downloading = path.with_name(path.name + ".part").exists()
                if downloading or info.st_size == 0 or info.st_size != last_size:
                    self.waiting[path] = info.st_size  # still being written
                    continue
                target = free_path(path.with_name(path.name + HOLD_SUFFIX))
                path.rename(target)
            except FileNotFoundError:
                del self.waiting[path]
                continue
            except OSError as exc:  # locked, e.g. by antivirus: retry
                log.warning("Cannot hold %s yet: %s", path.name, exc)
                continue
            del self.waiting[path]
            log.warning("Held downloaded file: %s", path.name)
            self.held.put((target, path))
            self.events.put("scam")

    def run(self, stop_event: threading.Event) -> None:
        observer = Observer()
        try:
            observer.schedule(self, str(self.folder), recursive=False)
            observer.start()
        except OSError as exc:
            log.error("Cannot watch %s: %s", self.folder, exc)
            return
        log.info("Watching downloads folder: %s", self.folder)
        try:
            while not stop_event.wait(1):
                try:
                    self.check()
                except Exception:
                    log.exception("Scam shield error")
        finally:
            observer.stop()
            observer.join(timeout=5)

    def handle(self, authenticate) -> None:
        """Main thread only: ask the parent about one held file."""
        if self.held.empty():
            return
        held, original = self.held.get()
        if not authenticate(f"allow the downloaded file '{original.name}' (Cancel keeps it blocked)"):
            log.info("File kept blocked: %s", held.name)
            return
        target = free_path(original)
        self.allowed[target] = held.stat().st_mtime_ns
        held.rename(target)
        log.info("Parent allowed file: %s", target.name)


REMOTE_APPS = {"anydesk.exe", "teamviewer.exe", "ultraviewer_desktop.exe"}
BROWSER_APPS = ["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"]
REMOTE_ALLOW_SECONDS = 1800
TRUSTED = {"sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
           "paytm.com", "phonepe.com", "amazon.in", "amazon.com", "flipkart.com"}
BRANDS = ["onlinesbi", "hdfcbank", "icicibank", "axisbank", "paytm", "phonepe",
          "amazon", "flipkart"]
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def is_lookalike(text: str) -> bool:
    """True if a copied web link imitates a well-known Indian site."""
    match = re.match(r"^(?:https?://|www\.)([^/\s?#:]+)\S*$", text.strip(), re.IGNORECASE)
    if not match:
        return False
    host = match.group(1).lower()
    host = host[4:] if host.startswith("www.") else host
    if any(host == d or host.endswith("." + d) for d in TRUSTED):
        return False
    plain = host.replace("0", "o").replace("1", "l").replace("rn", "m").replace("-", "")
    return any(brand in plain or SequenceMatcher(None, brand, plain.split(".")[0]).ratio() > 0.85
               for brand in BRANDS)


def startup_entries() -> set:
    import winreg
    found = set()
    places = [(winreg.HKEY_CURRENT_USER, RUN_KEY), (winreg.HKEY_LOCAL_MACHINE, RUN_KEY),
              (winreg.HKEY_LOCAL_MACHINE,
               r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
    for hive, path in places:
        try:
            with winreg.OpenKey(hive, path) as key:
                for index in range(winreg.QueryInfoKey(key)[1]):
                    found.add(winreg.EnumValue(key, index)[0])
        except OSError:
            continue
    return found


class ScamGuard:
    """Remote-access lock, panic hotkey, clipboard warnings and startup watch."""

    def __init__(self, config, events):
        self.config = config
        self.events = events
        self.allowed_until = 0.0
        self.asking = False
        self.last_clip = None

    def panic(self) -> None:
        """Ctrl+Shift+X: close browsers and remote-access apps at once."""
        for name in BROWSER_APPS + sorted(REMOTE_APPS):
            try:
                subprocess.run(["taskkill", "/F", "/T", "/IM", name], capture_output=True,
                               timeout=10,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except (OSError, subprocess.SubprocessError) as exc:
                log.error("Panic: cannot close %s: %s", name, exc)
        self.allowed_until = 0.0
        log.warning("Panic hotkey used")
        self.events.put("notice:panic:")

    def check_remote(self) -> None:
        if time.monotonic() < self.allowed_until:
            return
        closed = None
        for proc in psutil.process_iter(["name"]):
            name = (proc.info["name"] or "").lower()
            if name in REMOTE_APPS:
                try:
                    proc.kill()
                    closed = name
                except psutil.Error as exc:
                    log.error("Cannot close %s: %s", name, exc)
        if closed and not self.asking:
            self.asking = True
            log.warning("Remote access app closed: %s", closed)
            self.events.put(f"remote:{closed}")

    def handle_remote(self, name: str, authenticate) -> None:
        """Main thread only."""
        try:
            if authenticate(f"allow {name} for 30 minutes (never for unknown callers)"):
                self.allowed_until = time.monotonic() + REMOTE_ALLOW_SECONDS
                log.info("Remote access allowed by parent: %s", name)
        finally:
            self.asking = False

    def check_clipboard(self, text: str) -> None:
        """Warn about OTPs and fake links. Clipboard text is never saved or logged."""
        if text == self.last_clip:
            return
        first, self.last_clip = self.last_clip is None, text
        if first:
            return
        if re.fullmatch(r"\s*\d{6}\s*", text):
            self.events.put("notice:otp:")
        elif is_lookalike(text):
            log.warning("Suspicious link copied")
            self.events.put("notice:fake_link:")

    def check_startup(self) -> None:
        current = startup_entries()
        known = self.config.get("startup_baseline")
        if known is not None:
            for name in current - set(known):
                log.warning("New startup program: %s", name)
                self.events.put(f"notice:startup:{name}")
        if known is None or set(known) != current:
            self.config.set(startup_baseline=sorted(current))

    def run(self, stop_event) -> None:
        if sys.platform != "win32":
            return
        hotkey = None
        try:
            import keyboard
            hotkey = keyboard.add_hotkey("ctrl+shift+x", self.panic)
        except Exception:
            log.exception("Panic hotkey not available")
        try:
            import pyperclip
        except ImportError:
            pyperclip = None
            log.error("pyperclip missing: clipboard guard is off")
        ticks = 0
        while not stop_event.is_set():
            if self.config.get("protection_enabled"):
                tasks = [self.check_remote]
                if pyperclip:
                    tasks.append(lambda: self.check_clipboard(pyperclip.paste()))
                if ticks % 30 == 0:
                    tasks.append(self.check_startup)
                for task in tasks:
                    try:
                        task()
                    except Exception:
                        log.exception("Scam guard task failed")
            else:
                self.last_clip = None
            ticks += 1
            stop_event.wait(1)
        if hotkey:
            keyboard.remove_hotkey(hotkey)