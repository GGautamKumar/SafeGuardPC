"""Scam Shield: holds new executables in Downloads until a parent approves."""
import logging
import queue
import threading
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