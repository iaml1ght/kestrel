"""ADB device controller and inspection pipeline (Milestone M3).

Interfaces with connected Android devices (e.g., Redmi Turbo 4 or emulator)
under strict input validation and governance boundaries.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")


@dataclass(frozen=True)
class DeviceInfo:
    """Hardware and software state for a connected Android target."""

    serial: str
    model: str
    android_version: str
    sdk_version: int
    build_fingerprint: str
    selinux_mode: str
    is_rooted: bool


class DeviceController:
    """Governed ADB controller for authorized Android target devices."""

    def __init__(self, adb_path: str | None = None) -> None:
        self.adb = adb_path or shutil.which("adb") or "adb"

    def _exec(self, args: list[str], *, timeout: float = 10.0) -> tuple[int, str, str]:
        cmd = [self.adb, *args]
        proc = subprocess.run(  # noqa: S603
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def list_devices(self) -> list[dict[str, str]]:
        code, out, _ = self._exec(["devices", "-l"])
        devices: list[dict[str, str]] = []
        if code != 0:
            return devices
        for line in out.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                serial = parts[0]
                model = "unknown"
                for p in parts[2:]:
                    if p.startswith("model:"):
                        model = p.split(":", 1)[1]
                devices.append({"serial": serial, "model": model, "status": "authorized"})
        return devices

    def get_device_info(self, serial: str) -> DeviceInfo:
        if not _SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid device serial: {serial!r}")

        def _getprop(prop: str) -> str:
            _, out, _ = self._exec(["-s", serial, "shell", "getprop", prop])
            return out

        model = _getprop("ro.product.model") or "Android Device"
        android_ver = _getprop("ro.build.version.release") or "unknown"
        sdk_str = _getprop("ro.build.version.sdk")
        sdk = int(sdk_str) if sdk_str and sdk_str.isdigit() else 0
        fingerprint = _getprop("ro.build.fingerprint")

        _, selinux, _ = self._exec(["-s", serial, "shell", "getenforce"])
        _, su_check, _ = self._exec(["-s", serial, "shell", "which", "su"])
        is_rooted = bool(su_check and "su" in su_check)

        return DeviceInfo(
            serial=serial,
            model=model,
            android_version=android_ver,
            sdk_version=sdk,
            build_fingerprint=fingerprint,
            selinux_mode=selinux or "Unknown",
            is_rooted=is_rooted,
        )

    def list_packages(self, serial: str, *, third_party_only: bool = True) -> list[str]:
        if not _SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid device serial: {serial!r}")
        args = ["-s", serial, "shell", "pm", "list", "packages"]
        if third_party_only:
            args.append("-3")
        _, out, _ = self._exec(args)
        pkgs = []
        for raw_line in out.splitlines():
            cleaned = raw_line.strip()
            if cleaned.startswith("package:"):
                pkgs.append(cleaned.split(":", 1)[1])
        return sorted(pkgs)

    def shell(self, serial: str, *command: str, timeout: float = 15.0) -> tuple[int, str, str]:
        """Run one governed ``adb shell`` command and return (code, stdout, stderr).

        Callers pass raw arguments (never a single string), so no shell metacharacter
        can be smuggled through the serial or an argument list.
        """
        if not _SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid device serial: {serial!r}")
        if not command:
            raise ValueError("shell() requires at least one command argument")
        return self._exec(["-s", serial, "shell", *command], timeout=timeout)

    def set_http_proxy(self, serial: str, host: str, port: int) -> bool:
        if not _SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid device serial: {serial!r}")
        if not re.fullmatch(r"^[0-9a-zA-Z._-]+$", host) or port <= 0 or port > 65535:
            raise ValueError(f"Invalid proxy target: {host}:{port}")
        code, _, _ = self._exec(
            ["-s", serial, "shell", "settings", "put", "global", "http_proxy", f"{host}:{port}"]
        )
        return code == 0

    def clear_http_proxy(self, serial: str) -> bool:
        if not _SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid device serial: {serial!r}")
        code, _, _ = self._exec(
            ["-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"]
        )
        return code == 0
