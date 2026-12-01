"""Collects a snapshot of running processes."""
import psutil

ATTRS = ["pid", "name", "exe", "ppid", "create_time"]


def get_processes():
    """Return a list of process dicts.

    Processes whose executable path can't be read (usually access denied) are
    kept with ``path = None`` instead of being dropped, because an unreadable
    process is itself worth noting. Each dict also carries ``parent_name`` so
    heuristics can validate the process tree.
    """
    processes = []
    names_by_pid = {}

    for proc in psutil.process_iter(ATTRS):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        name = info.get("name") or ""
        names_by_pid[info["pid"]] = name.lower()
        processes.append({
            "pid": info["pid"],
            "name": name,
            "path": info.get("exe"),  # may be None
            "ppid": info.get("ppid"),
            "create_time": info.get("create_time"),
        })

    for p in processes:
        p["parent_name"] = names_by_pid.get(p["ppid"])  # None if parent is gone

    return processes
