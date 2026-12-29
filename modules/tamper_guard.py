"""Tamper protection: Task Manager, Incognito, USB, folder vault, health check."""
import logging
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil

from modules.core import LOG_PATH

if sys.platform == "win32":
    import win32con
    import win32gui
    import winreg

BLOCKED_PROCESSES = {"taskmgr.exe", "control.exe"}
PANEL_TITLES = ("control panel", "programs and features", "user accounts")
POLICIES = [(r"SOFTWARE\Policies\Google\Chrome", "IncognitoModeAvailability"),
            (r"SOFTWARE\Policies\Microsoft\Edge", "InPrivateModeAvailability")]
USB_KEY = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
HEALTH_SECONDS = 3600

log = logging.getLogger("safeguard")
_lock = threading.Lock()
_closed = False


def run_command(args: list):
    return subprocess.run(args, capture_output=True, text=True, timeout=60,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def set_incognito(blocked: bool) -> None:
    for path, name in POLICIES:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
            if blocked:
                winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 1)
            else:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass


def set_usb(blocked: bool) -> None:
    """Affects pendrives plugged in afterwards; keyboard and mouse keep working."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USB_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 4 if blocked else 3)


def safe_vault(folder: str, home: Path = None) -> bool:
    """Only an existing folder inside the user's profile may be locked."""
    if not folder:
        return False
    path, home = Path(folder).resolve(), (home or Path.home()).resolve()
    if not path.is_dir() or home not in path.parents:
        return False
    return path.relative_to(home).parts[0].lower() != "appdata"


def set_vault(folder: str, locked: bool) -> bool:
    change = ["/deny", "*S-1-1-0:(OI)(CI)(RD)"] if locked else ["/remove:d", "*S-1-1-0"]
    result = run_command(["icacls", folder, *change])
    if result.returncode != 0:
        log.error("Vault change failed: %s", result.stderr.strip())
    return result.returncode == 0


def apply_settings(config) -> None:
    """Change Windows only when the wanted state differs from the saved state."""
    with _lock:
        on = bool(config.get("protection_enabled")) and not _closed
        for option, flag, action in (("block_incognito", "incognito_blocked", set_incognito),
                                     ("block_usb", "usb_blocked", set_usb)):
            wanted = on and bool(config.get(option))
            if wanted != bool(config.get(flag)):
                if wanted:
                    config.set(**{flag: True})  # saved first, so a crash can recover
                action(wanted)
                if not wanted:
                    config.set(**{flag: False})
                log.info("%s is now %s", option, "on" if wanted else "off")

        folder = config.get("vault_folder") or ""
        wanted = folder if on and safe_vault(folder) else ""
        current = config.get("vault_locked") or ""
        if wanted != current:
            if current:
                if Path(current).exists() and not set_vault(current, False):
                    return
                config.set(vault_locked="")
            if wanted:
                config.set(vault_locked=wanted)
                if not set_vault(wanted, True):
                    config.set(vault_locked="")


def restore(config) -> None:
    """Undo all Windows changes (exit and uninstall)."""
    global _closed
    _closed = True
    try:
        apply_settings(config)
    except Exception:
        log.exception("Could not restore Windows settings")


def health_problems() -> list:
    checks = {"Defender": "(Get-MpComputerStatus).RealTimeProtectionEnabled",
              "Firewall": "-not (Get-NetFirewallProfile | Where-Object Enabled -eq 'False')"}
    problems = []
    for name, script in checks.items():
        result = run_command(["powershell", "-NoProfile", "-Command", script])
        if result.stdout.strip().lower() == "false":
            problems.append(name)
    return problems


def take_screenshot() -> None:
    try:
        from PIL import ImageGrab
        folder = LOG_PATH.parent / "alerts"
        folder.mkdir(parents=True, exist_ok=True)
        ImageGrab.grab(all_screens=True).save(folder / f"{time.strftime('%Y%m%d_%H%M%S')}.png")
        log.warning("Screenshot saved after 3 wrong passwords")
    except Exception:
        log.exception("Screenshot failed")


def close_tools() -> None:
    for proc in psutil.process_iter(["name"]):
        name = (proc.info["name"] or "").lower()
        if name in BLOCKED_PROCESSES:
            try:
                proc.kill()
                log.warning("Tamper guard closed %s", name)
            except psutil.Error as exc:
                log.error("Cannot close %s: %s", name, exc)

    def visit(hwnd, _extra):
        if (win32gui.IsWindowVisible(hwnd)
                and win32gui.GetClassName(hwnd) == "CabinetWClass"
                and any(x in win32gui.GetWindowText(hwnd).lower() for x in PANEL_TITLES)):
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
        return True

    win32gui.EnumWindows(visit, None)


def run(config, stop_event: threading.Event, events) -> None:
    if sys.platform != "win32":
        return
    next_health = time.monotonic() + 30
    while not stop_event.is_set():
        try:
            apply_settings(config)
            if config.get("protection_enabled"):
                close_tools()
                if time.monotonic() >= next_health:
                    next_health = time.monotonic() + HEALTH_SECONDS
                    for name in health_problems():
                        log.warning("Health check: %s is off", name)
                        events.put(f"notice:health:{name}")
        except Exception:
            log.exception("Tamper guard error")
        stop_event.wait(2)