import ctypes
import os
import platform
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from fedids.config import project_path

PACKAGES = ["flwr", "torch", "numpy", "pandas", "scikit-learn", "matplotlib", "pyyaml", "grpcio", "cryptography"]
TOOLS = [["docker", "--version"], ["openssl", "version"], ["tshark", "--version"]]


def total_ram_gb() -> float | None:
    if sys.platform == "win32":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                        ("total_phys", ctypes.c_ulonglong), ("avail_phys", ctypes.c_ulonglong),
                        ("total_page", ctypes.c_ulonglong), ("avail_page", ctypes.c_ulonglong),
                        ("total_virtual", ctypes.c_ulonglong), ("avail_virtual", ctypes.c_ulonglong),
                        ("avail_ext_virtual", ctypes.c_ulonglong)]
        status = MemoryStatus()
        status.length = ctypes.sizeof(MemoryStatus)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
        return status.total_phys / 1024**3
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        kb = int(meminfo.read_text().split("MemTotal:")[1].split()[0])
        return kb / 1024**2
    return None


def cpu_name() -> str:
    if sys.platform == "win32":
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor()


def tool_version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        return out.strip().splitlines()[0] if out.strip() else "not found"
    except (OSError, subprocess.TimeoutExpired):
        return "not found"


def package_version(name: str) -> str:
    try:
        return version(name)
    except PackageNotFoundError:
        return "not installed"


def collect() -> list[str]:
    import torch

    ram = total_ram_gb()
    lines = [
        f"OS: {platform.platform()}",
        f"CPU: {cpu_name()}",
        f"Logical cores: {os.cpu_count()}",
        f"RAM: {ram:.1f} GB" if ram else "RAM: unknown",
        f"Python: {sys.version.split()[0]}",
        f"Torch device: {'cuda' if torch.cuda.is_available() else 'cpu'}",
        "",
        "Packages:",
        *(f"  {name}=={package_version(name)}" for name in PACKAGES),
        "",
        "Tools:",
        *(f"  {cmd[0]}: {tool_version(cmd)}" for cmd in TOOLS),
    ]
    return lines


def main() -> None:
    out = project_path("results_dir") / "env_info.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(collect()) + "\n"
    out.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
