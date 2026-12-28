"""Shared paths, config, logging and password helpers (used by all phases)."""
import copy
import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

# PyInstaller --onefile unpacks to a temp folder that is deleted on exit, so
# persistent data lives beside the .exe, and bundled assets come from _MEIPASS.
if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
    RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))
else:
    APP_DIR = RESOURCE_DIR = Path(__file__).resolve().parent.parent

CONFIG_PATH = APP_DIR / "config.json"
LOG_PATH = APP_DIR / "logs" / "activity.log"
ICON_PATH = RESOURCE_DIR / "assets" / "shield.ico"

ITERATIONS = 200_000  # PBKDF2-HMAC-SHA256 rounds: slows down password guessing

DEFAULT_CONFIG = {
    "password_hash": "",
    "password_salt": "",
    "protection_enabled": True,
    "blocked_sites": [],
    "study_schedule": {"enabled": False, "start": "17:00", "end": "20:00", "sites": []},
}


class ConfigError(Exception):
    """config.json exists but cannot be read."""


def setup_logger() -> logging.Logger:
    logger = logging.getLogger("safeguard")
    if not logger.handlers:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            LOG_PATH, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


class Config:
    """Thread-safe wrapper around config.json."""

    def __init__(self, path: Path = CONFIG_PATH):
        self.path = path
        self._lock = threading.RLock()
        self._data = copy.deepcopy(DEFAULT_CONFIG)
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                self._data.update(loaded)
            except (OSError, ValueError, TypeError) as exc:
                # Never fall back to defaults: that would allow a new password.
                raise ConfigError(f"Cannot read {path}: {exc}") from exc

    def get(self, key):
        with self._lock:
            return copy.deepcopy(self._data.get(key))

    def set(self, **changes) -> None:
        """Save to disk first; memory changes only if the save succeeds."""
        with self._lock:
            new_data = {**self._data, **changes}
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(new_data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)  # atomic: no half-written config
            self._data = new_data

    # ---- password -------------------------------------------------------
    @staticmethod
    def _hash(password: str, salt: str) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS).hex()

    def has_password(self) -> bool:
        return bool(self.get("password_hash") and self.get("password_salt"))

    def set_password(self, password: str) -> None:
        salt = secrets.token_hex(16)
        self.set(password_salt=salt, password_hash=self._hash(password, salt))

    def verify_password(self, password: str) -> bool:
        if not self.has_password():
            return False
        actual = self._hash(password, self.get("password_salt"))
        return hmac.compare_digest(actual, self.get("password_hash"))
