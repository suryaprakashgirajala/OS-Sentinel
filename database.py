import sqlite3
from datetime import datetime

DATABASE_NAME = "os_sentinel.db"


def create_database():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS process_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            pid INTEGER NOT NULL,
            process_name TEXT NOT NULL,
            cpu_percent REAL NOT NULL,
            ram_mb REAL NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS file_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            file_path TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            level TEXT NOT NULL,
            process_name TEXT NOT NULL,
            pid INTEGER NOT NULL,
            reason TEXT NOT NULL
        )
    """)


    cursor.execute("""
        CREATE TABLE IF NOT EXISTS process_file_correlation (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            process_name TEXT NOT NULL,
            pid INTEGER NOT NULL,
            file_path TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS device_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            device_name TEXT NOT NULL,
            device_id TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def save_process_data(process_data):
    if not process_data:
        return
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for name, pid, cpu, ram_mb in process_data:
        cursor.execute("""
            INSERT INTO process_history (
                timestamp, pid, process_name, cpu_percent, ram_mb
            ) VALUES (?, ?, ?, ?, ?)
        """, (timestamp, pid, name, cpu, ram_mb))
    connection.commit()
    connection.close()


def get_process_history(pid, limit=50):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    cursor.execute("""
        SELECT timestamp, process_name, cpu_percent, ram_mb
        FROM process_history
        WHERE pid = ?
        ORDER BY id DESC
        LIMIT ?
    """, (pid, limit))
    history = cursor.fetchall()
    connection.close()
    history.reverse()
    return history


def get_behavior_profile(process_name):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    cursor.execute("""
        SELECT COUNT(*), AVG(cpu_percent), AVG(ram_mb)
        FROM process_history
        WHERE process_name = ?
    """, (process_name,))
    result = cursor.fetchone()
    connection.close()

    sample_count = result[0] or 0
    if sample_count == 0:
        return {"samples": 0, "avg_cpu": 0.0, "avg_ram": 0.0}

    return {
        "samples": sample_count,
        "avg_cpu": result[1] or 0.0,
        "avg_ram": result[2] or 0.0,
    }


def save_file_activity(event_type, file_path):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        INSERT INTO file_activity (timestamp, event_type, file_path)
        VALUES (?, ?, ?)
    """, (timestamp, event_type, file_path))
    connection.commit()
    connection.close()


def get_file_activity(limit=100):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    cursor.execute("""
        SELECT timestamp, event_type, file_path
        FROM file_activity
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    activity = cursor.fetchall()
    connection.close()
    activity.reverse()
    return activity


def get_recent_file_activity_count(minutes=1):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    cursor.execute("""
        SELECT COUNT(*)
        FROM file_activity
        WHERE datetime(timestamp) >= datetime('now', ?)
    """, (f"-{minutes} minutes",))
    result = cursor.fetchone()
    connection.close()
    return result[0] or 0


def save_alert(level, process_name, pid, reason, timestamp=None):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("""
        INSERT INTO alerts (
            timestamp, level, process_name, pid, reason
        ) VALUES (?, ?, ?, ?, ?)
    """, (timestamp, level, process_name, pid, reason))
    connection.commit()
    connection.close()


def get_alert_history(limit=100):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    cursor.execute("""
        SELECT timestamp, level, process_name, pid, reason
        FROM alerts
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    connection.close()
    rows.reverse()
    return rows


# =========================================================
# SAVE PROCESS-FILE CORRELATION
# =========================================================

def save_process_file_correlation(process_name, pid, file_path, timestamp=None):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO process_file_correlation (
            timestamp, process_name, pid, file_path
        ) VALUES (?, ?, ?, ?)
    """, (timestamp, process_name, pid, file_path))

    connection.commit()
    connection.close()


def get_process_file_correlations(pid=None, limit=100):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    if pid is None:
        cursor.execute("""
            SELECT timestamp, process_name, pid, file_path
            FROM process_file_correlation
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))
    else:
        cursor.execute("""
            SELECT timestamp, process_name, pid, file_path
            FROM process_file_correlation
            WHERE pid = ?
            ORDER BY id DESC
            LIMIT ?
        """, (pid, limit))

    rows = cursor.fetchall()
    connection.close()
    rows.reverse()
    return rows


# =========================================================
# DEVICE ACTIVITY
# =========================================================

def save_device_activity(event_type, device_name, device_id, timestamp=None):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO device_activity (
            timestamp, event_type, device_name, device_id
        ) VALUES (?, ?, ?, ?)
    """, (timestamp, event_type, device_name, device_id))

    connection.commit()
    connection.close()


def get_device_activity(limit=100):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT timestamp, event_type, device_name, device_id
        FROM device_activity
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()
    rows.reverse()
    return rows


def get_recent_device_count():
    try:
        from device_monitor import get_devices
        return len(get_devices())
    except Exception:
        return 0


# =========================================================
# GLOBAL HISTORY SEARCH
# =========================================================

def search_history(term="", limit=200):
    """Search process, file, alert, correlation and device history."""
    term = (term or "").strip()
    like = f"%{term}%"
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()
    results = []

    cursor.execute("""
        SELECT timestamp, 'PROCESS' AS source,
               process_name,
               CAST(pid AS TEXT),
               printf('CPU %.1f%% | RAM %.1f MB', cpu_percent, ram_mb)
        FROM process_history
        WHERE (? = '' OR process_name LIKE ? OR CAST(pid AS TEXT) LIKE ?
               OR timestamp LIKE ?)
        ORDER BY id DESC
        LIMIT ?
    """, (term, like, like, like, limit))
    results.extend(cursor.fetchall())

    cursor.execute("""
        SELECT timestamp, 'FILE' AS source,
               event_type,
               '',
               file_path
        FROM file_activity
        WHERE (? = '' OR event_type LIKE ? OR file_path LIKE ?
               OR timestamp LIKE ?)
        ORDER BY id DESC
        LIMIT ?
    """, (term, like, like, like, limit))
    results.extend(cursor.fetchall())

    cursor.execute("""
        SELECT timestamp, 'ALERT' AS source,
               process_name,
               CAST(pid AS TEXT),
               level || ' | ' || reason
        FROM alerts
        WHERE (? = '' OR level LIKE ? OR process_name LIKE ?
               OR CAST(pid AS TEXT) LIKE ? OR reason LIKE ?
               OR timestamp LIKE ?)
        ORDER BY id DESC
        LIMIT ?
    """, (term, like, like, like, like, like, limit))
    results.extend(cursor.fetchall())

    cursor.execute("""
        SELECT timestamp, 'CORRELATION' AS source,
               process_name,
               CAST(pid AS TEXT),
               file_path
        FROM process_file_correlation
        WHERE (? = '' OR process_name LIKE ? OR CAST(pid AS TEXT) LIKE ?
               OR file_path LIKE ? OR timestamp LIKE ?)
        ORDER BY id DESC
        LIMIT ?
    """, (term, like, like, like, like, limit))
    results.extend(cursor.fetchall())

    cursor.execute("""
        SELECT timestamp, 'DEVICE' AS source,
               event_type,
               '',
               device_name || ' | ' || device_id
        FROM device_activity
        WHERE (? = '' OR event_type LIKE ? OR device_name LIKE ?
               OR device_id LIKE ? OR timestamp LIKE ?)
        ORDER BY id DESC
        LIMIT ?
    """, (term, like, like, like, like, limit))
    results.extend(cursor.fetchall())

    connection.close()

    results.sort(key=lambda row: row[0], reverse=True)
    return results[:limit]
