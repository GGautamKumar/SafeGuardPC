"""Tamper Guard: closes Task Manager and Control Panel while protection is ON."""
import logging
import sys
import threading

import psutil

if sys.platform == "win32":
    import win32con
    import win32gui

BLOCKED_PROCESSES = {"taskmgr.exe", "control.exe"}
# Control Panel pages are Explorer windows, so they are matched by title
PANEL_TITLES = ("control panel", "programs and features", "user accounts")

log = logging.getLogger("safeguard")


def close_processes() -> None:
    for proc in psutil.process_iter(["name"]):
        name = (proc.info["name"] or "").lower()
        if name in BLOCKED_PROCESSES:
            try:
                proc.kill()
                log.warning("Tamper guard closed %s", name)
            except psutil.Error as exc:
                log.error("Cannot close %s: %s", name, exc)


def close_panel_windows() -> None:
    def visit(hwnd, _extra):
        if (win32gui.IsWindowVisible(hwnd)
                and win32gui.GetClassName(hwnd) == "CabinetWClass"
                and any(t in win32gui.GetWindowText(hwnd).lower() for t in PANEL_TITLES)):
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
            log.warning("Tamper guard closed a Control Panel window")
        return True

    win32gui.EnumWindows(visit, None)


def run(config, stop_event: threading.Event) -> None:
    if sys.platform != "win32":
        return
    while not stop_event.is_set():
        try:
            if config.get("protection_enabled"):
                close_processes()
                close_panel_windows()
        except Exception:
            log.exception("Tamper guard error")
        stop_event.wait(1)