import shutil
import time
from pathlib import Path


def cpu_times():
    values = [
        int(value)
        for value in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    ]
    idle = values[3] + values[4]
    return sum(values), idle


def collect_host_metrics():
    metrics = {
        "cpu_percent": None,
        "memory_used_bytes": None,
        "memory_total_bytes": None,
        "disk_used_bytes": None,
        "disk_total_bytes": None,
        "host_uptime_seconds": None,
    }

    try:
        total_before, idle_before = cpu_times()
        time.sleep(0.2)
        total_after, idle_after = cpu_times()

        total = total_after - total_before
        idle = idle_after - idle_before

        if total > 0:
            metrics["cpu_percent"] = round(
                max(0, min(100, 100 * (total - idle) / total)), 1
            )
    except (OSError, ValueError, IndexError):
        pass

    try:
        memory = {}

        for line in Path("/proc/meminfo").read_text().splitlines():
            name, value = line.split(":", 1)
            if name in ("MemTotal", "MemAvailable"):
                memory[name] = int(value.split()[0]) * 1024

        metrics["memory_total_bytes"] = memory["MemTotal"]
        metrics["memory_used_bytes"] = (
            memory["MemTotal"] - memory["MemAvailable"]
        )
    except (OSError, ValueError, KeyError):
        pass

    try:
        disk = shutil.disk_usage("/")
        metrics["disk_total_bytes"] = disk.total
        metrics["disk_used_bytes"] = disk.used
    except OSError:
        pass

    try:
        metrics["host_uptime_seconds"] = int(
            float(Path("/proc/uptime").read_text().split()[0])
        )
    except (OSError, ValueError, IndexError):
        pass

    return metrics
