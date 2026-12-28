"""Websites, SafeSearch, study mode, apps, bedtime and eye break."""
import ctypes
import logging
import os
import re
import subprocess
import sys
import threading
import time
from datetime import date, datetime
from pathlib import Path

import psutil

HOSTS_PATH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts"
START, END = "# >>> SafeGuardPC START", "# <<< SafeGuardPC END"
CHECK_SECONDS = 5
DEFAULT_STUDY_SITES = ["youtube.com", "facebook.com", "instagram.com", "snapchat.com",
                       "x.com", "reddit.com", "discord.com", "roblox.com", "poki.com"]
SAFE_HOSTS = {  # fixed addresses published for enforced safe mode
    "216.239.38.120": ["google.com", "www.google.com", "google.co.in", "www.google.co.in",
                       "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
                       "youtube.googleapis.com", "www.youtube-nocookie.com"],
    "204.79.197.220": ["www.bing.com"],
}
NEVER_KILL = {"system", "explorer.exe", "winlogon.exe", "csrss.exe", "services.exe",
              "lsass.exe", "svchost.exe", "safeguardpc.exe", "python.exe", "pythonw.exe"}
DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]+$")

log = logging.getLogger("safeguard")


def is_admin() -> bool:
    return sys.platform == "win32" and bool(ctypes.windll.shell32.IsUserAnAdmin())


def normalize_domain(text: str):
    host = text.strip().lower().split("://", 1)[-1]
    host = re.split(r"[/?#:]", host, maxsplit=1)[0].rstrip(".")
    host = host[4:] if host.startswith("www.") else host
    return host if len(host) <= 253 and DOMAIN_RE.match(host) else None


def parse_time(text: str):
    return datetime.strptime(text.strip(), "%H:%M").time()


def study_active(schedule: dict, now: datetime = None) -> bool:
    """True inside an enabled daily time window (may cross midnight)."""
    if not schedule or not schedule.get("enabled"):
        return False
    try:
        start, end = parse_time(schedule["start"]), parse_time(schedule["end"])
    except (KeyError, ValueError, AttributeError):
        log.error("Invalid schedule in config.json")
        return False
    current = (now or datetime.now()).time()
    if start <= end:
        return start <= current < end
    return current >= start or current < end


def idle_seconds() -> float:
    class LastInput(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
    info = LastInput(ctypes.sizeof(LastInput), 0)
    if sys.platform != "win32" or not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0
    return ((ctypes.windll.kernel32.GetTickCount() - info.dwTime) & 0xFFFFFFFF) / 1000


def set_interface(name: str, enable: bool) -> bool:
    try:
        result = subprocess.run(
            ["netsh", "interface", "set", "interface", f"name={name}",
             f"admin={'enable' if enable else 'disable'}"],
            capture_output=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        log.error("netsh failed: %s", exc)
        return False


class Blocker:
    def __init__(self, config, hosts_path: Path = HOSTS_PATH, events=None):
        self.config, self.hosts_path, self.events = config, hosts_path, events
        self._lock = threading.RLock()
        self._closed = False
        self._last_error = None
        self.screen_time = 0.0

    def _notify(self, key: str, name: str = ""):
        if self.events:
            self.events.put(f"notice:{key}:{name}")

    # ---- hosts file -----------------------------------------------------
    def active_domains(self) -> list:
        if not self.config.get("protection_enabled"):
            return []
        sites = list(self.config.get("blocked_sites") or [])
        schedule = self.config.get("study_schedule") or {}
        if study_active(schedule):
            sites += schedule.get("sites") or DEFAULT_STUDY_SITES
        return sorted({d for d in map(normalize_domain, sites) if d})

    def _entries(self) -> list:
        lines, blocked = [], set()
        for domain in self.active_domains():
            for name in (domain, f"www.{domain}", f"m.{domain}"):
                blocked.add(name)
                lines += [f"0.0.0.0 {name}", f":: {name}"]
        if self.config.get("protection_enabled") and self.config.get("safesearch") is not False:
            for address, names in SAFE_HOSTS.items():
                lines += [f"{address} {n}" for n in names if n not in blocked]
        return lines

    def sync(self) -> bool:
        with self._lock:
            try:
                self._write([] if self._closed else self._entries())
                self._last_error = None
                return True
            except OSError as exc:
                if str(exc) != self._last_error:
                    log.error("Cannot update hosts file: %s", exc)
                    self._last_error = str(exc)
                return False

    def _write(self, entries: list) -> None:
        old = self.hosts_path.read_bytes().decode("latin-1")
        kept, inside = [], False
        for line in old.splitlines(keepends=True):
            if line.strip() == START:
                inside = True
            elif line.strip() == END:
                inside = False
            elif not inside:
                kept.append(line)
        if inside:
            raise OSError("END marker missing; hosts file left unchanged")
        clean = new = "".join(kept)
        if entries:
            if new and not new.endswith("\n"):
                new += "\r\n"
            new += "\r\n".join([START, *entries, END]) + "\r\n"
        if new == old:
            return
        self.hosts_path.with_name("hosts.safeguard.bak").write_bytes(clean.encode("latin-1"))
        self.hosts_path.write_bytes(new.encode("latin-1"))
        log.info("Hosts file updated (%d entries)", len(entries))
        if sys.platform == "win32":
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=10,
                           creationflags=subprocess.CREATE_NO_WINDOW)

    # ---- apps and daily limits ------------------------------------------
    def check_apps(self, elapsed: float) -> None:
        if not self.config.get("protection_enabled"):
            return
        blocked = {a.lower() for a in self.config.get("blocked_apps") or []} - NEVER_KILL
        limits = {a.lower(): m for a, m in (self.config.get("app_limits") or {}).items()}
        running = {}
        for proc in psutil.process_iter(["name"]):
            name = (proc.info["name"] or "").lower()
            if name not in NEVER_KILL and (name in blocked or name in limits):
                running.setdefault(name, []).append(proc)
        usage = self.config.get("app_usage") or {}
        if usage.get("date") != str(date.today()):
            usage = {"date": str(date.today()), "seconds": {}}
        for name, procs in running.items():
            over = False
            if name in limits:
                used = usage["seconds"].get(name, 0) + elapsed
                usage["seconds"][name] = used
                over = used >= limits[name] * 60
            if name in blocked or over:
                for proc in procs:
                    try:
                        proc.kill()
                    except psutil.Error as exc:
                        log.error("Cannot close %s: %s", name, exc)
                log.warning("Closed app: %s", name)
                self._notify("app_closed" if name in blocked else "limit_reached", name)
        if any(n in limits for n in running):
            self.config.set(app_usage=usage)

    # ---- bedtime internet switch ----------------------------------------
    def check_network(self) -> None:
        with self._lock:
            bedtime = self.config.get("bedtime") or {}
            disabled = self.config.get("net_disabled") or []
            off = (not self._closed and self.config.get("protection_enabled")
                   and study_active(bedtime))
            if off:
                stats = psutil.net_if_stats()
                for name in bedtime.get("interfaces") or ["Wi-Fi", "Ethernet"]:
                    if name in stats and stats[name].isup:
                        if name not in disabled:  # saved first, so a crash can recover
                            disabled.append(name)
                            self.config.set(net_disabled=disabled)
                            self._notify("bedtime")
                        set_interface(name, False)
            elif disabled:
                self.config.set(net_disabled=[n for n in disabled if not set_interface(n, True)])

    def clear(self) -> None:
        """On exit or uninstall: restore the hosts file and the network."""
        with self._lock:
            self._closed = True
            self.sync()
            self.check_network()

    def run(self, stop_event: threading.Event) -> None:
        last = time.monotonic()
        while not stop_event.is_set():
            now = time.monotonic()
            elapsed, last = min(now - last, 30), now
            for task in (self.sync, lambda: self.check_apps(elapsed), self.check_network):
                try:
                    task()
                except Exception:
                    log.exception("Blocker task failed")
            minutes = self.config.get("eye_break_minutes")
            minutes = 45 if minutes is None else minutes
            self.screen_time = 0 if idle_seconds() > 300 else self.screen_time + elapsed
            if minutes and self.screen_time >= minutes * 60:
                self.screen_time = 0
                self._notify("eye_break")
            stop_event.wait(CHECK_SECONDS)