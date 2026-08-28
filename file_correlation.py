import os
import psutil


def _is_under_folder(path, folder):
    try:
        path_abs = os.path.normcase(os.path.abspath(path))
        folder_abs = os.path.normcase(os.path.abspath(folder))
        return os.path.commonpath([path_abs, folder_abs]) == folder_abs
    except (ValueError, OSError):
        return False


def collect_process_file_correlations(
    watch_folder,
    exclude_pids=None,
    max_processes=500,
    max_files_per_process=20,
):
    """
    Scan running processes for open files inside the monitored folder.

    This intentionally scans independently of the top-CPU process list so
    low-CPU processes such as Notepad can also be discovered.

    This is open-handle evidence, not proof that a process created, modified,
    renamed, or deleted a file.
    """

    correlations = {}

    if not os.path.isdir(watch_folder):
        return correlations

    excluded = set(exclude_pids or ())

    try:
        processes = psutil.process_iter(["pid", "name"])
    except Exception:
        return correlations

    checked = 0

    for process in processes:
        if checked >= max_processes:
            break

        try:
            pid = process.info["pid"]
            name = process.info.get("name") or "Unknown"

            if pid in excluded:
                continue

            checked += 1

            open_files = process.open_files()

        except (
            psutil.AccessDenied,
            psutil.NoSuchProcess,
            psutil.ZombieProcess,
            PermissionError,
            OSError,
        ):
            continue

        matched = []
        seen = set()

        for entry in open_files:
            path = getattr(entry, "path", "")

            if not path or path in seen:
                continue

            if _is_under_folder(path, watch_folder):
                seen.add(path)
                matched.append(path)

                if len(matched) >= max_files_per_process:
                    break

        if matched:
            correlations[pid] = {
                "name": name,
                "files": matched,
                "count": len(matched),
            }

    return correlations
