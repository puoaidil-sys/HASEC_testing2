"""
Collects real hardware identifiers from the local machine:
  - hostname
  - MAC address (via uuid.getnode())
  - BIOS serial number (best-effort, platform-specific)

These are combined into a single SHA-256 "fingerprint" that uniquely
identifies this device to the HASEC server.
"""
import socket
import uuid
import subprocess
import platform
import hashlib


def get_hostname():
    try:
        return socket.gethostname()
    except Exception:
        return "unknown-host"


def get_mac_address():
    try:
        node = uuid.getnode()
        # getnode() can return a random/multicast address on some VMs;
        # we still use it consistently as a stable per-boot fallback.
        mac = ":".join(f"{(node >> ele) & 0xff:02x}" for ele in range(40, -1, -8))
        return mac
    except Exception:
        return "unknown-mac"


def get_bios_serial():
    """Best-effort BIOS serial number lookup. Falls back to 'unavailable'
    if the platform command isn't accessible (e.g. no permissions, VM,
    sandboxed env)."""
    system = platform.system()
    try:
        if system == "Windows":
            # PowerShell CIM is preferred (wmic is deprecated/removed on
            # newer Windows builds); fall back to wmic if it's still there.
            try:
                out = subprocess.check_output(
                    ["powershell", "-NoProfile", "-Command",
                     "(Get-CimInstance -ClassName Win32_BIOS).SerialNumber"],
                    stderr=subprocess.DEVNULL, timeout=8
                ).decode(errors="ignore").strip()
                if out:
                    return out
            except Exception:
                pass
            try:
                out = subprocess.check_output(
                    ["wmic", "bios", "get", "serialnumber"], stderr=subprocess.DEVNULL, timeout=5
                ).decode(errors="ignore")
                lines = [l.strip() for l in out.splitlines() if l.strip() and "SerialNumber" not in l]
                if lines:
                    return lines[0]
            except Exception:
                pass

        elif system == "Darwin":  # macOS
            out = subprocess.check_output(
                ["system_profiler", "SPHardwareDataType"], stderr=subprocess.DEVNULL, timeout=5
            ).decode(errors="ignore")
            for line in out.splitlines():
                if "Serial Number" in line:
                    return line.split(":")[-1].strip()

        elif system == "Linux":
            # Reading BIOS serial usually needs root; try the standard path first.
            try:
                with open("/sys/class/dmi/id/product_serial") as f:
                    val = f.read().strip()
                    if val:
                        return val
            except Exception:
                pass
            try:
                out = subprocess.check_output(
                    ["sudo", "-n", "dmidecode", "-s", "bios-serial-number"],
                    stderr=subprocess.DEVNULL, timeout=5
                ).decode(errors="ignore").strip()
                if out:
                    return out
            except Exception:
                pass
            # fallback: machine-id is stable per install even without BIOS access
            try:
                with open("/etc/machine-id") as f:
                    return f.read().strip()
            except Exception:
                pass
    except Exception:
        pass
    return "unavailable"


def get_fingerprint():
    """Combine hostname + MAC + BIOS serial into one stable SHA-256 hash."""
    hostname = get_hostname()
    mac = get_mac_address()
    bios_serial = get_bios_serial()
    raw = f"{hostname}|{mac}|{bios_serial}"
    fingerprint = hashlib.sha256(raw.encode()).hexdigest()
    return {
        "hostname": hostname,
        "mac_address": mac,
        "bios_serial": bios_serial,
        "fingerprint": fingerprint,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(get_fingerprint(), indent=2))
