"""Website blocker (Windows hosts file) and Study Schedule."""
import ctypes
import logging
import os
import re
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

HOSTS_PATH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts"
START = "# >>> SafeGuardPC START"
END = "# <<< SafeGuardPC END"
CHECK_SECONDS = 10
DEFAULT_STUDY_SITES = [
    "youtube.com", "facebook.com", "instagram.com", "snapchat.com", "x.com",
    "reddit.com", "discord.com", "roblox.com", "poki.com", "miniclip.com",
]
DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]+$")

log = logging.getLogger("safeguard")


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def normalize_domain(text: str):
    """'https://www.Example.com/page' -> 'example.com'. None if invalid."""
    host = text.strip().lower()
    host = host.split("://", 1)[-1]
    host = re.split(r"[/?#:]", host, maxsplit=1)[0].rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host if len(host) <= 253 and DOMAIN_RE.match(host) else None


def parse_time(text: str):
    return datetime.strptime(text.strip(), "%H:%M").time()


def study_active(schedule: dict, now: datetime = None) -> bool:
    if not schedule or not schedule.get("enabled"):
        return False
    try:
        start, end = parse_time(schedule["start"]), parse_time(schedule["end"])
    except (KeyError, ValueError, AttributeError):
        log.error("Invalid study schedule in config.json")
        return False
    current = (now or datetime.now()).time()
    if start <= end:
        return start <= current < end
    return current >= start or current < end  # crosses midnight


class Blocker:
    def __init__(self, config, hosts_path: Path = HOSTS_PATH):
        self.config = config
        self.hosts_path = hosts_path
        self._lock = threading.Lock()
        self._last_error = None

    def active_domains(self) -> list:
        if not self.config.get("protection_enabled"):
            return []
        sites = list(self.config.get("blocked_sites") or [])
        schedule = self.config.get("study_schedule") or {}
        if study_active(schedule):
            sites += schedule.get("sites") or DEFAULT_STUDY_SITES
        return sorted({d for d in map(normalize_domain, sites) if d})

    def sync(self) -> bool:
        """Make the hosts file match the settings. False if it failed."""
        with self._lock:
            try:
                self._write(self.active_domains())
                self._last_error = None
                return True
            except OSError as exc:
                if str(exc) != self._last_error:  # don't flood the log
                    log.error("Cannot update hosts file: %s", exc)
                    self._last_error = str(exc)
                return False

    def clear(self) -> None:
        """Remove only our entries (used when the parent exits the app)."""
        with self._lock:
            try:
                self._write([])
            except OSError as exc:
                log.error("Cannot clean hosts file: %s", exc)

    def _write(self, domains: list) -> None:
        # latin-1 maps every byte 1:1, so other people's lines stay untouched
        old = self.hosts_path.read_bytes().decode("latin-1")
        kept, inside = [], False
        for line in old.splitlines(keepends=True):
            marker = line.strip()
            if marker == START:
                inside = True
            elif marker == END:
                inside = False
            elif not inside:
                kept.append(line)
        if inside:
            raise OSError("SafeGuardPC END marker missing; hosts file left unchanged")
        new = "".join(kept)
        if domains:
            if new and not new.endswith("\n"):
                new += "\r\n"
            block = [START]
            for domain in domains:
                for name in (domain, f"www.{domain}", f"m.{domain}"):
                    block += [f"0.0.0.0 {name}", f":: {name}"]
            new += "\r\n".join(block + [END]) + "\r\n"
        if new == old:
            return
        backup = self.hosts_path.with_name("hosts.safeguard.bak")
        if not backup.exists():
            backup.write_bytes(old.encode("latin-1"))
        self.hosts_path.write_bytes(new.encode("latin-1"))
        log.info("Hosts file updated: %d domain(s) blocked", len(domains))
        self._flush_dns()

    @staticmethod
    def _flush_dns() -> None:
        if sys.platform != "win32":
            return
        try:
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=10,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("DNS flush failed: %s", exc)

    def run(self, stop_event: threading.Event) -> None:
        """Background loop: applies the schedule and repairs manual edits."""
        while not stop_event.is_set():
            try:
                self.sync()
            except Exception:
                log.exception("Blocker loop error")
            stop_event.wait(CHECK_SECONDS)