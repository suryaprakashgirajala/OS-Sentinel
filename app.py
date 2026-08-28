import sys
import os
import psutil
import pyqtgraph as pg
import time
import sqlite3
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak

from database import (
    create_database,
    save_process_data,
    get_process_history,
    get_behavior_profile,
    get_file_activity,
    get_recent_file_activity_count,
    save_file_activity,
    save_alert,
    get_alert_history,
    save_process_file_correlation,
    get_process_file_correlations,
    save_device_activity,
    get_device_activity,
    get_recent_device_count,
    search_history,
)

from ml_detector import detect_anomaly
from file_correlation import collect_process_file_correlations
from device_monitor import get_devices

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from PySide6.QtWidgets import (
    QApplication,
    QLabel,
    QMainWindow,
    QVBoxLayout,
    QWidget,
    QGridLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QDialog,
    QPushButton,
    QLineEdit,
    QMessageBox,
)

from PySide6.QtCore import (
    Qt,
    QThread,
    Signal,
)


# =========================================================
# FOLDER TO MONITOR
# =========================================================

WATCH_FOLDER = (
    r"C:\Users\gsp56\OneDrive\Documents\Desktop"
    r"\OS-Sentinel\OS-Sentinel-Test"
)


# =========================================================
# FILE ACTIVITY HANDLER
# =========================================================

class FileActivityHandler(FileSystemEventHandler):

    def on_created(self, event):

        if not event.is_directory:
            try:
                save_file_activity(
                    "CREATED",
                    event.src_path
                )
            except Exception as error:
                print("File activity error:", error)

    def on_modified(self, event):

        if not event.is_directory:
            try:
                save_file_activity(
                    "MODIFIED",
                    event.src_path
                )
            except Exception as error:
                print("File activity error:", error)

    def on_deleted(self, event):

        if not event.is_directory:
            try:
                save_file_activity(
                    "DELETED",
                    event.src_path
                )
            except Exception as error:
                print("File activity error:", error)

    def on_moved(self, event):

        if not event.is_directory:
            try:
                save_file_activity(
                    "RENAMED",
                    f"{event.src_path} -> {event.dest_path}"
                )
            except Exception as error:
                print("File activity error:", error)


# =========================================================
# FILE MONITOR THREAD
# =========================================================

class FileMonitorThread(QThread):

    def __init__(self):

        super().__init__()

        self.running = True
        self.observer = None

    def run(self):

        if not os.path.isdir(WATCH_FOLDER):

            print("File monitor folder not found:")
            print(WATCH_FOLDER)

            return

        handler = FileActivityHandler()

        self.observer = Observer()

        self.observer.schedule(
            handler,
            WATCH_FOLDER,
            recursive=True
        )

        self.observer.start()

        try:

            while self.running:
                self.msleep(500)

        except Exception as error:

            print(
                "File monitor error:",
                error
            )

        finally:

            if self.observer is not None:
                self.observer.stop()
                self.observer.join()

    def stop(self):

        self.running = False


# =========================================================
# PROCESS MONITOR THREAD
# =========================================================

class MonitoringThread(QThread):

    # One Python object avoids PySide6 dict conversion issues.
    data_updated = Signal(object)

    def __init__(self):

        super().__init__()

        self.running = True

        # PID of OS Sentinel itself
        self.current_pid = os.getpid()

        # Save history every 5 seconds
        self.save_counter = 0

        # Run ML every 5 seconds
        self.ml_counter = 0

        # Sustained anomaly tracking
        self.anomaly_counts = {}

        self.anomaly_threshold = 3

        # Latest ML results
        self.ml_results = {}

        # Latest process -> file correlations
        self.file_correlations = {}

        # Run correlation collection every 10 seconds
        self.correlation_counter = 0

        # USB/device state
        self.device_counter = 0
        self.previous_devices = get_devices()
        self.current_devices = self.previous_devices

    def run(self):

        while self.running:

            try:

                # =================================================
                # SYSTEM INFORMATION
                # =================================================

                cpu_usage = psutil.cpu_percent(
                    interval=None
                )

                ram_usage = (
                    psutil.virtual_memory().percent
                )

                disk_usage = (
                    psutil.disk_usage(
                        "C:\\"
                    ).percent
                )

                process_count = len(
                    psutil.pids()
                )

                # =================================================
                # PROCESS INFORMATION
                # =================================================

                process_data = []

                for process in psutil.process_iter(
                    [
                        "pid",
                        "name",
                        "memory_info"
                    ]
                ):

                    try:

                        pid = process.info["pid"]

                        name = (
                            process.info["name"]
                            or "Unknown"
                        )

                        # Don't monitor OS Sentinel itself
                        if pid == self.current_pid:
                            continue

                        # Ignore idle process
                        if (
                            name.lower()
                            == "system idle process"
                        ):
                            continue

                        memory_info = (
                            process.info["memory_info"]
                        )

                        if memory_info is None:

                            ram_mb = 0.0

                        else:

                            ram_mb = (
                                memory_info.rss
                                / (1024 * 1024)
                            )

                        try:

                            cpu = process.cpu_percent(
                                interval=None
                            )

                        except (
                            psutil.AccessDenied,
                            psutil.NoSuchProcess,
                            psutil.ZombieProcess,
                            PermissionError,
                        ):

                            continue

                        process_data.append(
                            (
                                name,
                                pid,
                                cpu,
                                ram_mb
                            )
                        )

                    except (
                        psutil.AccessDenied,
                        psutil.NoSuchProcess,
                        psutil.ZombieProcess,
                        PermissionError,
                        AttributeError,
                    ):

                        continue

                # =================================================
                # PROCESS <-> FILE CORRELATION
                # =================================================

                self.correlation_counter += 1

                if self.correlation_counter >= 10:

                    try:
                        # Scan independently of CPU ranking so low-CPU
                        # processes such as Notepad can be discovered.
                        self.file_correlations = (
                            collect_process_file_correlations(
                                WATCH_FOLDER,
                                exclude_pids={self.current_pid},
                                max_processes=500,
                                max_files_per_process=20,
                            )
                        )

                        # Store current open-file evidence in SQLite.
                        for pid, data in self.file_correlations.items():
                            for file_path in data.get("files", []):
                                try:
                                    save_process_file_correlation(
                                        data.get("name", "Unknown"),
                                        pid,
                                        file_path,
                                    )
                                except Exception as correlation_save_error:
                                    print(
                                        "Correlation save error:",
                                        correlation_save_error
                                    )

                    except Exception as correlation_error:
                        print(
                            "Correlation error:",
                            correlation_error
                        )

                    self.correlation_counter = 0

                # =================================================
                # SORT AND BUILD DISPLAY LIST
                # =================================================

                process_data.sort(
                    key=lambda item: item[2],
                    reverse=True
                )

                # Always show top 20 CPU processes, plus any process
                # currently holding a monitored file.
                display_processes = process_data[:20]

                display_pids = {
                    item[1] for item in display_processes
                }

                for pid, correlation in self.file_correlations.items():
                    if pid in display_pids:
                        continue

                    for item in process_data:
                        if item[1] == pid:
                            display_processes.append(item)
                            display_pids.add(pid)
                            break

                display_processes.sort(
                    key=lambda item: item[2],
                    reverse=True
                )

                # =================================================
                # SAVE PROCESS HISTORY
                # =================================================

                self.save_counter += 1

                if self.save_counter >= 5:

                    save_process_data(
                        display_processes
                    )

                    self.save_counter = 0

                # =================================================
                # RECENT FILE ACTIVITY
                # =================================================

                recent_file_count = (
                    get_recent_file_activity_count(
                        1
                    )
                )

                # =================================================
                # SUSTAINED ANOMALY DETECTION
                # =================================================

                anomaly_data = {}

                current_pids = set()

                for (
                    name,
                    pid,
                    cpu,
                    ram_mb
                ) in display_processes:

                    current_pids.add(pid)

                    profile = get_behavior_profile(
                        name
                    )

                    samples = profile["samples"]
                    avg_cpu = profile["avg_cpu"]
                    avg_ram = profile["avg_ram"]

                    if samples < 10:

                        self.anomaly_counts[pid] = 0

                        continue

                    cpu_abnormal = (
                        cpu > avg_cpu * 2
                        and cpu > 10
                    )

                    ram_abnormal = (
                        ram_mb > avg_ram * 1.5
                        and ram_mb > 100
                    )

                    if (
                        cpu_abnormal
                        or ram_abnormal
                    ):

                        self.anomaly_counts[pid] = (
                            self.anomaly_counts.get(
                                pid,
                                0
                            ) + 1
                        )

                    else:

                        self.anomaly_counts[pid] = 0

                    if (
                        self.anomaly_counts[pid]
                        >= self.anomaly_threshold
                    ):

                        anomaly_data[pid] = {
                            "name": name,
                            "cpu": cpu,
                            "ram": ram_mb,
                            "consecutive_checks":
                                self.anomaly_counts[pid],
                            "avg_cpu": avg_cpu,
                            "avg_ram": avg_ram,
                        }

                # Remove old PIDs
                old_pids = (
                    set(
                        self.anomaly_counts.keys()
                    )
                    - current_pids
                )

                for old_pid in old_pids:

                    del self.anomaly_counts[
                        old_pid
                    ]

                # =================================================
                # MACHINE LEARNING
                # =================================================

                self.ml_counter += 1

                if self.ml_counter >= 5:

                    new_ml_results = {}

                    # Analyze top 10 processes
                    for (
                        name,
                        pid,
                        cpu,
                        ram_mb
                    ) in display_processes[:10]:

                        try:

                            result = detect_anomaly(
                                name,
                                cpu,
                                ram_mb
                            )

                            new_ml_results[pid] = {
                                "name": name,
                                "status":
                                    result["status"],
                                "is_anomaly":
                                    result["is_anomaly"],
                                "score":
                                    result["score"],
                                "samples":
                                    result["samples"],
                            }

                        except Exception as error:

                            print(
                                "ML error:",
                                error
                            )

                    self.ml_results = (
                        new_ml_results
                    )

                    self.ml_counter = 0

                # =================================================
                # USB / DEVICE MONITORING
                # =================================================

                self.device_counter += 1

                if self.device_counter >= 10:

                    try:
                        self.current_devices = get_devices()

                        added_devices = (
                            self.current_devices - self.previous_devices
                        )

                        removed_devices = (
                            self.previous_devices - self.current_devices
                        )

                        for device_id, device_name in added_devices:
                            try:
                                save_device_activity(
                                    "CONNECTED",
                                    device_name,
                                    device_id,
                                )
                            except Exception as device_save_error:
                                print(
                                    "Device save error:",
                                    device_save_error
                                )

                        for device_id, device_name in removed_devices:
                            try:
                                save_device_activity(
                                    "REMOVED",
                                    device_name,
                                    device_id,
                                )
                            except Exception as device_save_error:
                                print(
                                    "Device save error:",
                                    device_save_error
                                )

                        self.previous_devices = self.current_devices

                    except Exception as device_error:
                        print(
                            "Device monitoring error:",
                            device_error
                        )

                    self.device_counter = 0

                device_count = len(self.current_devices)

                # =================================================
                # SEND DATA TO GUI
                # =================================================

                dashboard_data = (
                    cpu_usage,
                    ram_usage,
                    disk_usage,
                    process_count,
                    display_processes,
                    anomaly_data,
                    recent_file_count,
                    self.ml_results,
                    self.file_correlations,
                    device_count
                )

                self.data_updated.emit(
                    dashboard_data
                )

            except Exception as error:

                print(
                    "Monitoring error:",
                    error
                )

            self.msleep(1000)

    def stop(self):

        self.running = False


# =========================================================
# MAIN OS SENTINEL WINDOW
# =========================================================

class OSSentinel(QMainWindow):

    def __init__(self):

        super().__init__()

        create_database()

        self.current_anomalies = {}
        self.recent_file_count = 0
        self.current_ml_results = {}
        self.current_file_correlations = {}
        self.current_device_count = 0
        self.current_cpu_usage = 0.0
        self.current_ram_usage = 0.0
        self.current_disk_usage = 0.0
        self.current_process_count = 0

        # =================================================
        # ALERT SYSTEM
        # =================================================

        self.alert_history = []
        self.last_alert_times = {}
        self.alert_cooldown_seconds = 30
        self.alert_dialog = None

        # Load previously saved alerts from SQLite.
        self.load_saved_alerts()


        # =================================================
        # GRAPH HISTORY
        # =================================================

        self.cpu_history = []
        self.ram_history = []

        self.graph_points = 60

        # =================================================
        # WINDOW
        # =================================================

        self.setWindowTitle(
            "OS Sentinel"
        )

        self.resize(
            1250,
            900
        )

        # =================================================
        # TITLE
        # =================================================

        title = QLabel(
            "OS SENTINEL"
        )

        title.setAlignment(
            Qt.AlignCenter
        )

        title.setStyleSheet("""
            font-size: 28px;
            font-weight: bold;
            padding: 6px;
        """)

        subtitle = QLabel(
            "Intelligent Process Behavioral Profiling "
            "and Anomaly Detection"
        )

        subtitle.setAlignment(
            Qt.AlignCenter
        )

        subtitle.setStyleSheet("""
            font-size: 14px;
            padding-bottom: 5px;
        """)

        # =================================================
        # ALERT STATUS
        # =================================================

        self.alert_label = QLabel(
            "System Status: Monitoring normally"
        )

        self.alert_label.setAlignment(
            Qt.AlignCenter
        )

        self.alert_label.setStyleSheet("""
            font-size: 14px;
            font-weight: bold;
            padding: 6px;
        """)

        # =================================================
        # SYSTEM VALUES
        # =================================================

        self.cpu_label = QLabel(
            "CPU Usage: --%"
        )

        self.ram_label = QLabel(
            "RAM Usage: --%"
        )

        self.disk_label = QLabel(
            "Disk Usage: --%"
        )

        self.process_label = QLabel(
            "Running Processes: --"
        )

        self.file_label = QLabel(
            "Recent File Events (1 min): --"
        )

        self.device_label = QLabel(
            "Connected USB/Devices: --"
        )

        for label in (
            self.cpu_label,
            self.ram_label,
            self.disk_label,
            self.process_label,
            self.file_label,
            self.device_label,
        ):

            label.setStyleSheet("""
                font-size: 16px;
                font-weight: bold;
                padding: 4px;
            """)

        # =================================================
        # SYSTEM GRID
        # =================================================

        system_grid = QGridLayout()

        system_grid.setVerticalSpacing(2)

        system_grid.addWidget(
            self.cpu_label,
            0,
            0
        )

        system_grid.addWidget(
            self.ram_label,
            0,
            1
        )

        system_grid.addWidget(
            self.disk_label,
            1,
            0
        )

        system_grid.addWidget(
            self.process_label,
            1,
            1
        )

        system_grid.addWidget(
            self.file_label,
            2,
            0
        )

        system_grid.addWidget(
            self.device_label,
            2,
            1
        )

        # =================================================
        # GRAPH TITLE
        # =================================================

        graph_title = QLabel(
            "SYSTEM ACTIVITY"
        )

        graph_title.setStyleSheet("""
            font-size: 19px;
            font-weight: bold;
            padding-top: 4px;
            padding-bottom: 2px;
        """)

        # =================================================
        # CPU GRAPH
        # =================================================

        self.cpu_graph = pg.PlotWidget()

        self.cpu_graph.setTitle(
            "CPU Usage (%)"
        )

        self.cpu_graph.setYRange(
            0,
            100
        )

        self.cpu_graph.setLimits(
            yMin=0,
            yMax=100
        )

        self.cpu_graph.setXRange(
            0,
            self.graph_points - 1,
            padding=0
        )

        self.cpu_graph.showGrid(
            x=True,
            y=True
        )

        self.cpu_graph.setLabel(
            "left",
            "CPU %"
        )

        self.cpu_graph.setLabel(
            "bottom",
            "Samples"
        )

        self.cpu_graph.setMouseEnabled(
            x=False,
            y=False
        )

        self.cpu_graph.setFixedHeight(
            165
        )

        self.cpu_curve = (
            self.cpu_graph.plot()
        )

        # =================================================
        # RAM GRAPH
        # =================================================

        self.ram_graph = pg.PlotWidget()

        self.ram_graph.setTitle(
            "RAM Usage (%)"
        )

        self.ram_graph.setYRange(
            0,
            100
        )

        self.ram_graph.setLimits(
            yMin=0,
            yMax=100
        )

        self.ram_graph.setXRange(
            0,
            self.graph_points - 1,
            padding=0
        )

        self.ram_graph.showGrid(
            x=True,
            y=True
        )

        self.ram_graph.setLabel(
            "left",
            "RAM %"
        )

        self.ram_graph.setLabel(
            "bottom",
            "Samples"
        )

        self.ram_graph.setMouseEnabled(
            x=False,
            y=False
        )

        self.ram_graph.setFixedHeight(
            165
        )

        self.ram_curve = (
            self.ram_graph.plot()
        )

        # =================================================
        # GRAPH LAYOUT
        # =================================================

        graph_layout = QGridLayout()

        graph_layout.setSpacing(
            8
        )

        graph_layout.addWidget(
            self.cpu_graph,
            0,
            0
        )

        graph_layout.addWidget(
            self.ram_graph,
            0,
            1
        )

        # =================================================
        # PROCESS TITLE
        # =================================================

        process_title = QLabel(
            "RUNNING PROCESSES"
        )

        process_title.setStyleSheet("""
            font-size: 20px;
            font-weight: bold;
            padding-top: 4px;
            padding-bottom: 3px;
        """)

        # =================================================
        # PROCESS TABLE
        # =================================================

        self.process_table = QTableWidget()

        self.process_table.setColumnCount(
            7
        )

        self.process_table.setHorizontalHeaderLabels([
            "Process Name",
            "PID",
            "CPU %",
            "RAM",
            "ML",
            "Files",
            "Status"
        ])

        self.process_table.horizontalHeader().setSectionResizeMode(
            0,
            QHeaderView.Stretch
        )

        for column in (
            1,
            2,
            3,
            4,
            5,
            6
        ):

            self.process_table.horizontalHeader().setSectionResizeMode(
                column,
                QHeaderView.ResizeToContents
            )

        self.process_table.setAlternatingRowColors(
            True
        )

        # The table is allowed to use the remaining window space.
        self.process_table.setMinimumHeight(
            180
        )

        self.process_table.setSizeAdjustPolicy(
            QTableWidget.AdjustIgnored
        )

        self.process_table.verticalHeader().setDefaultSectionSize(
            28
        )

        self.process_table.cellClicked.connect(
            self.show_process_details
        )

        # =================================================
        # FILE ACTIVITY BUTTON
        # =================================================

        file_activity_button = QPushButton(
            "View File Activity"
        )

        file_activity_button.setMinimumHeight(
            38
        )

        file_activity_button.setStyleSheet("""
            font-size: 15px;
            padding: 6px;
        """)

        file_activity_button.clicked.connect(
            self.show_file_activity
        )

        # =================================================
        # ALERT BUTTON
        # =================================================

        alerts_button = QPushButton(
            "View Alerts"
        )

        alerts_button.setMinimumHeight(
            38
        )

        alerts_button.setStyleSheet("""
            font-size: 15px;
            padding: 6px;
        """)

        alerts_button.clicked.connect(
            self.show_alert_history
        )

        # =================================================
        # SEARCH BUTTON
        # =================================================

        search_button = QPushButton(
            "Search History"
        )

        search_button.setMinimumHeight(
            38
        )

        search_button.setStyleSheet("""
            font-size: 15px;
            padding: 6px;
        """)

        search_button.clicked.connect(
            self.show_search_history
        )

        # =================================================
        # REPORT BUTTON
        # =================================================

        report_button = QPushButton(
            "Generate System Report"
        )

        report_button.setMinimumHeight(
            38
        )

        report_button.setStyleSheet("""
            font-size: 15px;
            padding: 6px;
        """)

        report_button.clicked.connect(
            self.generate_system_report
        )

        # =================================================
        # DEVICE ACTIVITY BUTTON
        # =================================================

        device_button = QPushButton(
            "View Device Activity"
        )

        device_button.setMinimumHeight(
            38
        )

        device_button.setStyleSheet("""
            font-size: 15px;
            padding: 6px;
        """)

        device_button.clicked.connect(
            self.show_device_activity
        )

        # =================================================
        # MAIN LAYOUT
        # =================================================

        layout = QVBoxLayout()

        layout.setContentsMargins(
            10,
            6,
            10,
            6
        )

        layout.setSpacing(
            4
        )

        layout.addWidget(
            title
        )

        layout.addWidget(
            subtitle
        )

        layout.addWidget(
            self.alert_label
        )

        layout.addLayout(
            system_grid
        )

        layout.addWidget(
            graph_title
        )

        layout.addLayout(
            graph_layout
        )

        layout.addWidget(
            process_title
        )

        # Important:
        # Stretch factor = 1, so this table receives
        # remaining vertical space.
        layout.addWidget(
            self.process_table,
            1
        )

        # Buttons remain BELOW the table.
        button_layout = QGridLayout()

        button_layout.setSpacing(8)

        button_layout.addWidget(
            file_activity_button,
            0,
            0
        )

        button_layout.addWidget(
            device_button,
            0,
            1
        )

        button_layout.addWidget(
            alerts_button,
            0,
            2
        )

        button_layout.addWidget(
            search_button,
            0,
            3
        )

        button_layout.addWidget(
            report_button,
            0,
            4
        )

        layout.addLayout(
            button_layout
        )

        container = QWidget()

        container.setLayout(
            layout
        )

        self.setCentralWidget(
            container
        )

        # =================================================
        # START PROCESS MONITOR
        # =================================================

        self.monitor_thread = (
            MonitoringThread()
        )

        self.monitor_thread.data_updated.connect(
            self.update_dashboard
        )

        self.monitor_thread.start()

        # =================================================
        # START FILE MONITOR
        # =================================================

        self.file_monitor_thread = (
            FileMonitorThread()
        )

        self.file_monitor_thread.start()

    # =====================================================
    # UPDATE DASHBOARD
    # =====================================================

    def update_dashboard(
        self,
        dashboard_data
    ):

        (
            cpu_usage,
            ram_usage,
            disk_usage,
            process_count,
            process_data,
            anomaly_data,
            recent_file_count,
            ml_results,
            file_correlations,
            device_count
        ) = dashboard_data

        self.current_cpu_usage = float(cpu_usage)
        self.current_ram_usage = float(ram_usage)
        self.current_disk_usage = float(disk_usage)
        self.current_process_count = int(process_count)
        self.current_device_count = int(device_count)

        self.current_anomalies = (
            anomaly_data
        )

        self.recent_file_count = (
            recent_file_count
        )

        self.current_ml_results = (
            ml_results
        )

        self.current_file_correlations = (
            file_correlations
        )

        self.current_device_count = device_count

        # =================================================
        # ALERT CHECK
        # =================================================

        self.check_for_alerts(
            process_data,
            anomaly_data,
            ml_results
        )

        # =================================================
        # GRAPH DATA
        # =================================================

        self.cpu_history.append(
            float(cpu_usage)
        )

        self.ram_history.append(
            float(ram_usage)
        )

        # Keep latest 60 samples
        self.cpu_history = (
            self.cpu_history[
                -self.graph_points:
            ]
        )

        self.ram_history = (
            self.ram_history[
                -self.graph_points:
            ]
        )

        # X values
        cpu_x = list(
            range(
                len(self.cpu_history)
            )
        )

        ram_x = list(
            range(
                len(self.ram_history)
            )
        )

        # Update CPU graph
        self.cpu_curve.setData(
            cpu_x,
            self.cpu_history
        )

        # Update RAM graph
        self.ram_curve.setData(
            ram_x,
            self.ram_history
        )

        # =================================================
        # SYSTEM LABELS
        # =================================================

        self.cpu_label.setText(
            f"CPU Usage: "
            f"{cpu_usage:.1f}%"
        )

        self.ram_label.setText(
            f"RAM Usage: "
            f"{ram_usage:.1f}%"
        )

        self.disk_label.setText(
            f"Disk Usage: "
            f"{disk_usage:.1f}%"
        )

        self.process_label.setText(
            f"Running Processes: "
            f"{process_count}"
        )

        self.file_label.setText(
            f"Recent File Events (1 min): "
            f"{recent_file_count}"
        )

        self.device_label.setText(
            f"Connected USB/Devices: "
            f"{device_count}"
        )

        # =================================================
        # PROCESS TABLE
        # =================================================

        self.process_table.setRowCount(
            len(process_data)
        )

        for row, process in enumerate(
            process_data
        ):

            name, pid, cpu, ram_mb = process

            self.process_table.setItem(
                row,
                0,
                QTableWidgetItem(
                    name
                )
            )

            self.process_table.setItem(
                row,
                1,
                QTableWidgetItem(
                    str(pid)
                )
            )

            self.process_table.setItem(
                row,
                2,
                QTableWidgetItem(
                    f"{cpu:.1f}%"
                )
            )

            self.process_table.setItem(
                row,
                3,
                QTableWidgetItem(
                    f"{ram_mb:.1f} MB"
                )
            )

            # ML status
            ml_result = (
                ml_results.get(
                    pid
                )
            )

            if ml_result is None:

                ml_text = "LEARNING"

            elif ml_result["is_anomaly"]:

                ml_text = "ANOMALY"

            else:

                ml_text = "NORMAL"

            self.process_table.setItem(
                row,
                4,
                QTableWidgetItem(
                    ml_text
                )
            )

            # Current monitored files associated with this process
            correlation = file_correlations.get(pid)

            if correlation is None:
                file_count_text = "0"
            else:
                file_count_text = str(
                    correlation.get("count", 0)
                )

            self.process_table.setItem(
                row,
                5,
                QTableWidgetItem(
                    file_count_text
                )
            )

            # Overall status
            if pid in anomaly_data:

                status = (
                    "SUSTAINED ANOMALY"
                )

            elif (
                ml_result is not None
                and ml_result["is_anomaly"]
            ):

                status = "ML ANOMALY"

            else:

                status = "NORMAL"

            self.process_table.setItem(
                row,
                6,
                QTableWidgetItem(
                    status
                )
            )

    # =====================================================
    # ALERT SYSTEM
    # =====================================================

    def load_saved_alerts(self):

        self.alert_history = []

        try:
            rows = get_alert_history(100)

            for row in rows:
                self.alert_history.append({
                    "time": row[0],
                    "level": row[1],
                    "name": row[2],
                    "pid": row[3],
                    "reason": row[4],
                })
        except Exception as error:
            print("Alert history load error:", error)

    def check_for_alerts(
        self,
        process_data,
        anomaly_data,
        ml_results
    ):

        now = time.time()

        candidates = []

        # -------------------------------------------------
        # SUSTAINED ANOMALIES HAVE HIGHEST PRIORITY
        # -------------------------------------------------

        for pid, data in anomaly_data.items():

            candidates.append({
                "pid": pid,
                "name": data["name"],
                "level": "HIGH",
                "reason": (
                    "Sustained abnormal CPU/RAM behavior "
                    f"for {data['consecutive_checks']} "
                    "consecutive checks."
                )
            })

        # -------------------------------------------------
        # ML ANOMALIES
        # -------------------------------------------------

        for pid, result in ml_results.items():

            if not result.get("is_anomaly"):
                continue

            # Avoid duplicate alert when the same PID is already
            # reported as a sustained anomaly.
            if pid in anomaly_data:
                continue

            candidates.append({
                "pid": pid,
                "name": result.get(
                    "name",
                    "Unknown"
                ),
                "level": "MEDIUM",
                "reason": (
                    "Machine learning detected an unusual "
                    f"CPU/RAM pattern "
                    f"(score {result.get('score', 0):.0f}/100)."
                )
            })

        # -------------------------------------------------
        # CREATE ALERTS WITH COOLDOWN
        # -------------------------------------------------

        for candidate in candidates:

            pid = candidate["pid"]

            last_time = self.last_alert_times.get(
                pid,
                0
            )

            if now - last_time < self.alert_cooldown_seconds:
                continue

            self.last_alert_times[pid] = now

            timestamp = time.strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            alert_record = {
                "time": timestamp,
                "pid": pid,
                "name": candidate["name"],
                "level": candidate["level"],
                "reason": candidate["reason"],
            }

            self.alert_history.append(
                alert_record
            )

            try:
                save_alert(
                    alert_record["level"],
                    alert_record["name"],
                    alert_record["pid"],
                    alert_record["reason"],
                    alert_record["time"]
                )
            except Exception as error:
                print("Alert save error:", error)

            # Keep the history manageable.
            self.alert_history = (
                self.alert_history[-100:]
            )

            self.show_alert_popup(
                alert_record
            )

    def show_alert_popup(
        self,
        alert_record
    ):

        # Don't stack many popups on top of each other.
        if (
            self.alert_dialog is not None
            and self.alert_dialog.isVisible()
        ):
            self.alert_label.setText(
                "ALERT: "
                f"{alert_record['name']} "
                f"(PID {alert_record['pid']})"
            )
            return

        dialog = QDialog(
            self
        )

        dialog.setWindowTitle(
            "OS Sentinel Alert"
        )

        dialog.resize(
            520,
            300
        )

        layout = QVBoxLayout()

        title = QLabel(
            "OS SENTINEL ALERT"
        )

        title.setAlignment(
            Qt.AlignCenter
        )

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)

        layout.addWidget(
            title
        )

        layout.addWidget(
            QLabel(
                f"Level: {alert_record['level']}"
            )
        )

        layout.addWidget(
            QLabel(
                f"Process: {alert_record['name']}"
            )
        )

        layout.addWidget(
            QLabel(
                f"PID: {alert_record['pid']}"
            )
        )

        reason = QLabel(
            f"Reason: {alert_record['reason']}"
        )

        reason.setWordWrap(
            True
        )

        layout.addWidget(
            reason
        )

        layout.addWidget(
            QLabel(
                f"Time: {alert_record['time']}"
            )
        )

        close_button = QPushButton(
            "Dismiss"
        )

        close_button.clicked.connect(
            dialog.close
        )

        layout.addWidget(
            close_button
        )

        dialog.setLayout(
            layout
        )

        self.alert_dialog = dialog

        self.alert_label.setText(
            "ALERT: "
            f"{alert_record['name']} "
            f"(PID {alert_record['pid']}) - "
            f"{alert_record['level']}"
        )

        dialog.finished.connect(
            lambda: self._alert_dialog_closed()
        )

        # Non-modal: the monitoring dashboard stays usable.
        dialog.setModal(False)
        dialog.show()

    def _alert_dialog_closed(self):

        self.alert_dialog = None

        self.alert_label.setText(
            "System Status: Monitoring normally"
        )

    def show_alert_history(
        self
    ):

        dialog = QDialog(
            self
        )

        dialog.setWindowTitle(
            "Alert History"
        )

        dialog.resize(
            850,
            500
        )

        layout = QVBoxLayout()

        title = QLabel(
            "OS SENTINEL - ALERT HISTORY"
        )

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)

        layout.addWidget(
            title
        )

        table = QTableWidget()

        table.setColumnCount(5)

        table.setHorizontalHeaderLabels([
            "Time",
            "Level",
            "Process",
            "PID",
            "Reason"
        ])

        table.horizontalHeader().setSectionResizeMode(
            0,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            1,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            2,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            3,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            4,
            QHeaderView.Stretch
        )

        table.setRowCount(
            len(self.alert_history)
        )

        # Newest first.
        for row, record in enumerate(
            reversed(self.alert_history)
        ):

            table.setItem(
                row,
                0,
                QTableWidgetItem(
                    record["time"]
                )
            )

            table.setItem(
                row,
                1,
                QTableWidgetItem(
                    record["level"]
                )
            )

            table.setItem(
                row,
                2,
                QTableWidgetItem(
                    record["name"]
                )
            )

            table.setItem(
                row,
                3,
                QTableWidgetItem(
                    str(record["pid"])
                )
            )

            table.setItem(
                row,
                4,
                QTableWidgetItem(
                    record["reason"]
                )
            )

        layout.addWidget(
            table
        )

        if not self.alert_history:

            layout.addWidget(
                QLabel(
                    "No alerts recorded yet."
                )
            )

        dialog.setLayout(
            layout
        )

        dialog.exec()


    # =====================================================
    # PROCESS DETAILS
    # =====================================================

    def show_process_details(
        self,
        row,
        column
    ):

        pid_item = self.process_table.item(
            row,
            1
        )

        if pid_item is None:
            return

        try:

            pid = int(
                pid_item.text()
            )

            process = psutil.Process(
                pid
            )

            name = process.name()

            # CPU
            try:

                cpu = process.cpu_percent(
                    interval=0.1
                )

            except (
                psutil.AccessDenied,
                psutil.NoSuchProcess,
                psutil.ZombieProcess,
                PermissionError,
            ):

                cpu = 0.0

            # RAM
            try:

                ram_mb = (
                    process.memory_info().rss
                    / (1024 * 1024)
                )

            except (
                psutil.AccessDenied,
                psutil.NoSuchProcess,
                psutil.ZombieProcess,
                PermissionError,
            ):

                ram_mb = 0.0

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            PermissionError,
        ):

            return

        # =================================================
        # PROFILE
        # =================================================

        profile = get_behavior_profile(
            name
        )

        sample_count = profile[
            "samples"
        ]

        avg_cpu = profile[
            "avg_cpu"
        ]

        avg_ram = profile[
            "avg_ram"
        ]

        # =================================================
        # RULE SCORE
        # =================================================

        if sample_count < 10:

            rule_score = 0.0

            cpu_reason = (
                "Not enough CPU history"
            )

            ram_reason = (
                "Not enough RAM history"
            )

        else:

            # CPU
            if cpu > avg_cpu:

                cpu_difference = (
                    cpu - avg_cpu
                )

                cpu_baseline = max(
                    avg_cpu,
                    5.0
                )

                cpu_score = min(
                    50,
                    (
                        cpu_difference
                        / cpu_baseline
                    ) * 50
                )

                cpu_reason = (
                    f"CPU is {cpu_difference:.1f}% "
                    f"above normal"
                )

            else:

                cpu_score = 0

                cpu_reason = (
                    "CPU is at or below normal"
                )

            # RAM
            if ram_mb > avg_ram:

                ram_difference = (
                    ram_mb - avg_ram
                )

                ram_baseline = max(
                    avg_ram,
                    50.0
                )

                ram_score = min(
                    30,
                    (
                        ram_difference
                        / ram_baseline
                    ) * 30
                )

                ram_reason = (
                    f"RAM is {ram_difference:.1f} MB "
                    f"above normal"
                )

            else:

                ram_score = 0

                ram_reason = (
                    "RAM is at or below normal"
                )

            rule_score = (
                cpu_score
                + ram_score
            )

        # =================================================
        # ML RESULT
        # =================================================

        ml_result = (
            self.current_ml_results.get(
                pid
            )
        )

        if ml_result is None:

            ml_score = 0.0
            ml_status = "LEARNING"

        else:

            ml_score = ml_result[
                "score"
            ]

            ml_status = ml_result[
                "status"
            ]

        # =================================================
        # FILE ACTIVITY
        # =================================================

        if self.recent_file_count >= 20:

            file_score = 15

        elif self.recent_file_count >= 10:

            file_score = 8

        else:

            file_score = 0

        file_reason = (
            f"{self.recent_file_count} "
            f"file events in the last minute"
        )

        # =================================================
        # PROCESS <-> FILE CORRELATION
        # =================================================

        correlation = self.current_file_correlations.get(
            pid,
            {}
        )

        correlated_files = correlation.get(
            "files",
            []
        )

        correlated_file_count = len(
            correlated_files
        )

        # Small additional risk contribution.
        # Open-file evidence is supporting evidence only.
        correlation_score = min(
            10,
            correlated_file_count * 2
        )

        if correlated_file_count:
            correlation_reason = (
                f"{correlated_file_count} monitored file(s) "
                f"currently open by this process"
            )
        else:
            correlation_reason = (
                "No monitored files currently open by this process"
            )

        # =================================================
        # COMBINED RISK
        # =================================================

        if sample_count < 10:

            combined_score = None

        else:

            combined_score = (
                rule_score * 0.60
                + ml_score * 0.25
                + file_score
                + correlation_score
            )

            combined_score = min(
                100,
                max(
                    0,
                    combined_score
                )
            )

        # =================================================
        # SUSTAINED ANOMALY
        # =================================================

        sustained_anomaly = (
            pid in self.current_anomalies
        )

        # =================================================
        # FINAL STATUS
        # =================================================

        if combined_score is None:

            final_status = "LEARNING"

        elif sustained_anomaly:

            final_status = (
                "SUSTAINED ANOMALY"
            )

        elif combined_score < 30:

            final_status = "LOW RISK"

        elif combined_score < 60:

            final_status = "MEDIUM RISK"

        else:

            final_status = "HIGH RISK"

        # =================================================
        # DETAILS WINDOW
        # =================================================

        dialog = QDialog(
            self
        )

        dialog.setWindowTitle(
            "Process Details"
        )

        dialog.resize(
            600,
            750
        )

        layout = QVBoxLayout()

        title = QLabel(
            "PROCESS DETAILS"
        )

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)

        layout.addWidget(
            title
        )

        layout.addSpacing(
            10
        )

        for text in (
            f"Process Name: {name}",
            f"PID: {pid}",
            f"Current CPU: {cpu:.1f}%",
            f"Current RAM: {ram_mb:.1f} MB",
        ):

            layout.addWidget(
                QLabel(text)
            )

        # Profile
        profile_title = QLabel(
            "BEHAVIOR PROFILE"
        )

        profile_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
            margin-top: 10px;
        """)

        layout.addWidget(
            profile_title
        )

        layout.addWidget(
            QLabel(
                f"Samples Collected: "
                f"{sample_count}"
            )
        )

        layout.addWidget(
            QLabel(
                f"Normal CPU: "
                f"{avg_cpu:.1f}%"
            )
        )

        layout.addWidget(
            QLabel(
                f"Normal RAM: "
                f"{avg_ram:.1f} MB"
            )
        )

        # ML
        ml_title = QLabel(
            "MACHINE LEARNING"
        )

        ml_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
            margin-top: 10px;
        """)

        layout.addWidget(
            ml_title
        )

        layout.addWidget(
            QLabel(
                f"ML Status: "
                f"{ml_status}"
            )
        )

        layout.addWidget(
            QLabel(
                f"ML Anomaly Score: "
                f"{ml_score:.1f}/100"
            )
        )

        # File activity
        file_title = QLabel(
            "FILE ACTIVITY"
        )

        file_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
            margin-top: 10px;
        """)

        layout.addWidget(
            file_title
        )

        layout.addWidget(
            QLabel(
                file_reason
            )
        )

        # =================================================
        # CORRELATED FILES
        # =================================================

        correlation_title = QLabel(
            "PROCESS ↔ FILE CORRELATION"
        )

        correlation_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
            margin-top: 10px;
        """)

        layout.addWidget(
            correlation_title
        )

        layout.addWidget(
            QLabel(
                correlation_reason
            )
        )

        if correlated_files:

            files_text = "\n".join(
                f"• {path}"
                for path in correlated_files
            )

            files_label = QLabel(
                files_text
            )

            files_label.setWordWrap(
                True
            )

            layout.addWidget(
                files_label
            )

        # Combined risk
        risk_title = QLabel(
            "COMBINED RISK ANALYSIS"
        )

        risk_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
            margin-top: 10px;
        """)

        layout.addWidget(
            risk_title
        )

        if combined_score is None:

            layout.addWidget(
                QLabel(
                    "Combined Risk: Learning..."
                )
            )

        else:

            layout.addWidget(
                QLabel(
                    f"Rule-Based Score: "
                    f"{rule_score:.0f}/80"
                )
            )

            layout.addWidget(
                QLabel(
                    f"ML Score: "
                    f"{ml_score:.0f}/100"
                )
            )

            layout.addWidget(
                QLabel(
                    f"Combined Risk: "
                    f"{combined_score:.0f}/100"
                )
            )

            layout.addWidget(
                QLabel(
                    f"Status: "
                    f"{final_status}"
                )
            )

            explanation = QLabel(
                f"• {cpu_reason}\n"
                f"• {ram_reason}\n"
                f"• {file_reason}\n"
                f"• {correlation_reason}"
            )

            layout.addWidget(
                explanation
            )

            if sustained_anomaly:

                consecutive_checks = (
                    self.current_anomalies[
                        pid
                    ][
                        "consecutive_checks"
                    ]
                )

                layout.addWidget(
                    QLabel(
                        f"• Abnormal behavior persisted "
                        f"for {consecutive_checks} "
                        f"consecutive checks."
                    )
                )

        # History
        history_button = QPushButton(
            "View Behavior History"
        )

        history_button.clicked.connect(
            lambda: self.show_process_history(
                pid,
                name
            )
        )

        layout.addSpacing(
            10
        )

        layout.addWidget(
            history_button
        )

        dialog.setLayout(
            layout
        )

        dialog.exec()

    # =====================================================
    # PROCESS HISTORY
    # =====================================================

    def show_process_history(
        self,
        pid,
        process_name
    ):

        history = get_process_history(
            pid
        )

        dialog = QDialog(
            self
        )

        dialog.setWindowTitle(
            f"Behavior History - "
            f"{process_name}"
        )

        dialog.resize(
            700,
            500
        )

        layout = QVBoxLayout()

        title = QLabel(
            f"{process_name} - BEHAVIOR HISTORY"
        )

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)

        layout.addWidget(
            title
        )

        table = QTableWidget()

        table.setColumnCount(
            3
        )

        table.setHorizontalHeaderLabels([
            "Time",
            "CPU %",
            "RAM"
        ])

        table.horizontalHeader().setSectionResizeMode(
            0,
            QHeaderView.Stretch
        )

        table.horizontalHeader().setSectionResizeMode(
            1,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            2,
            QHeaderView.ResizeToContents
        )

        table.setAlternatingRowColors(
            True
        )

        table.setRowCount(
            len(history)
        )

        for row, record in enumerate(
            history
        ):

            table.setItem(
                row,
                0,
                QTableWidgetItem(
                    record[0]
                )
            )

            table.setItem(
                row,
                1,
                QTableWidgetItem(
                    f"{record[2]:.1f}%"
                )
            )

            table.setItem(
                row,
                2,
                QTableWidgetItem(
                    f"{record[3]:.1f} MB"
                )
            )

        layout.addWidget(
            table
        )

        if history:

            average_cpu = sum(
                record[2]
                for record in history
            ) / len(history)

            average_ram = sum(
                record[3]
                for record in history
            ) / len(history)

            layout.addWidget(
                QLabel(
                    f"Average CPU: "
                    f"{average_cpu:.1f}%     "
                    f"Average RAM: "
                    f"{average_ram:.1f} MB"
                )
            )

        else:

            layout.addWidget(
                QLabel(
                    "No behavior history available yet."
                )
            )

        dialog.setLayout(
            layout
        )

        dialog.exec()

    # =====================================================
    # FILE ACTIVITY
    # =====================================================

    def show_file_activity(
        self
    ):

        activity = get_file_activity(
            100
        )

        dialog = QDialog(
            self
        )

        dialog.setWindowTitle(
            "File Activity"
        )

        dialog.resize(
            900,
            600
        )

        layout = QVBoxLayout()

        title = QLabel(
            "RECENT FILE ACTIVITY"
        )

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)

        layout.addWidget(
            title
        )

        count_label = QLabel(
            f"File events in the last minute: "
            f"{self.recent_file_count}"
        )

        count_label.setStyleSheet("""
            font-size: 15px;
            font-weight: bold;
            padding: 5px;
        """)

        layout.addWidget(
            count_label
        )

        table = QTableWidget()

        table.setColumnCount(
            3
        )

        table.setHorizontalHeaderLabels([
            "Time",
            "Event",
            "File Path"
        ])

        table.horizontalHeader().setSectionResizeMode(
            0,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            1,
            QHeaderView.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            2,
            QHeaderView.Stretch
        )

        table.setRowCount(
            len(activity)
        )

        for row, record in enumerate(
            activity
        ):

            table.setItem(
                row,
                0,
                QTableWidgetItem(
                    record[0]
                )
            )

            table.setItem(
                row,
                1,
                QTableWidgetItem(
                    record[1]
                )
            )

            table.setItem(
                row,
                2,
                QTableWidgetItem(
                    record[2]
                )
            )

        layout.addWidget(
            table
        )

        dialog.setLayout(
            layout
        )

        dialog.exec()

    # =====================================================
    # DEVICE ACTIVITY
    # =====================================================

    def show_device_activity(
        self
    ):

        activity = get_device_activity(
            100
        )

        dialog = QDialog(
            self
        )

        dialog.setWindowTitle(
            "Device Activity"
        )

        dialog.resize(900, 600)

        layout = QVBoxLayout()

        title = QLabel(
            "OS SENTINEL - DEVICE ACTIVITY"
        )

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)

        layout.addWidget(title)

        count_label = QLabel(
            f"Currently connected USB/Devices: "
            f"{self.current_device_count}"
        )

        count_label.setStyleSheet("""
            font-size: 15px;
            font-weight: bold;
            padding: 5px;
        """)

        layout.addWidget(count_label)

        table = QTableWidget()
        table.setColumnCount(4)

        table.setHorizontalHeaderLabels([
            "Time",
            "Event",
            "Device",
            "Device ID"
        ])

        table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.Stretch
        )

        table.setRowCount(len(activity))

        for row, record in enumerate(activity):

            for column, value in enumerate(record):
                table.setItem(
                    row,
                    column,
                    QTableWidgetItem(str(value))
                )

        layout.addWidget(table)

        if not activity:
            layout.addWidget(
                QLabel(
                    "No device connection/removal events recorded yet."
                )
            )

        dialog.setLayout(layout)
        dialog.exec()

    # =====================================================
    # SEARCH / INVESTIGATION
    # =====================================================

    def show_search_history(self):

        dialog = QDialog(self)
        dialog.setWindowTitle("History Search & Investigation")
        dialog.resize(1050, 650)

        layout = QVBoxLayout()

        title = QLabel("OS SENTINEL - HISTORY SEARCH")
        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
        """)
        layout.addWidget(title)

        search_row = QGridLayout()

        search_input = QLineEdit()
        search_input.setPlaceholderText(
            "Search process, PID, file, alert, device, event or date..."
        )

        search_button = QPushButton("Search")
        clear_button = QPushButton("Clear")

        search_row.addWidget(search_input, 0, 0)
        search_row.addWidget(search_button, 0, 1)
        search_row.addWidget(clear_button, 0, 2)

        layout.addLayout(search_row)

        count_label = QLabel("Showing recent history")
        layout.addWidget(count_label)

        table = QTableWidget()
        table.setColumnCount(5)
        table.setHorizontalHeaderLabels([
            "Time",
            "Source",
            "Process / Event",
            "PID",
            "Details"
        ])

        table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeToContents
        )
        table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.Stretch
        )
        table.setAlternatingRowColors(True)

        layout.addWidget(table)

        def refresh_results():
            term = search_input.text().strip()
            results = search_history(term, 200)

            table.setRowCount(len(results))

            for row, record in enumerate(results):
                for column, value in enumerate(record):
                    table.setItem(
                        row,
                        column,
                        QTableWidgetItem(str(value))
                    )

            if term:
                count_label.setText(
                    f"Found {len(results)} result(s) for: {term}"
                )
            else:
                count_label.setText(
                    f"Showing latest {len(results)} history record(s)"
                )

        search_button.clicked.connect(refresh_results)
        search_input.returnPressed.connect(refresh_results)
        clear_button.clicked.connect(
            lambda: (search_input.clear(), refresh_results())
        )

        refresh_results()

        dialog.setLayout(layout)
        dialog.exec()

    # =====================================================
    # PDF SYSTEM REPORT
    # =====================================================

    def generate_system_report(self):
        """Generate a PDF summary from the current dashboard and SQLite history."""
        try:
            reports_dir = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "reports"
            )
            os.makedirs(reports_dir, exist_ok=True)

            timestamp = datetime.now()
            filename = timestamp.strftime("os_sentinel_report_%Y%m%d_%H%M%S.pdf")
            report_path = os.path.join(reports_dir, filename)

            connection = sqlite3.connect("os_sentinel.db")
            cursor = connection.cursor()

            def count_rows(table_name):
                cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
                return cursor.fetchone()[0]

            process_history_count = count_rows("process_history")
            file_activity_count = count_rows("file_activity")
            alert_count = count_rows("alerts")
            correlation_count = count_rows("process_file_correlation")
            device_activity_count = count_rows("device_activity")

            cursor.execute("""
                SELECT timestamp, level, process_name, pid, reason
                FROM alerts
                ORDER BY id DESC
                LIMIT 15
            """)
            alerts = cursor.fetchall()

            cursor.execute("""
                SELECT timestamp, event_type, file_path
                FROM file_activity
                ORDER BY id DESC
                LIMIT 15
            """)
            files = cursor.fetchall()

            cursor.execute("""
                SELECT timestamp, event_type, device_name, device_id
                FROM device_activity
                ORDER BY id DESC
                LIMIT 15
            """)
            devices = cursor.fetchall()

            cursor.execute("""
                SELECT timestamp, process_name, pid, file_path
                FROM process_file_correlation
                ORDER BY id DESC
                LIMIT 15
            """)
            correlations = cursor.fetchall()

            cursor.execute("""
                SELECT process_name, COUNT(*) AS samples, AVG(cpu_percent), AVG(ram_mb)
                FROM process_history
                GROUP BY process_name
                ORDER BY samples DESC
                LIMIT 10
            """)
            profiles = cursor.fetchall()

            connection.close()

            styles = getSampleStyleSheet()
            title_style = ParagraphStyle(
                "ReportTitle",
                parent=styles["Title"],
                alignment=TA_CENTER,
                fontSize=22,
                spaceAfter=8,
            )
            heading_style = ParagraphStyle(
                "ReportHeading",
                parent=styles["Heading2"],
                fontSize=14,
                spaceBefore=10,
                spaceAfter=6,
            )
            small_style = ParagraphStyle(
                "Small",
                parent=styles["BodyText"],
                fontSize=8,
                leading=10,
            )

            doc = SimpleDocTemplate(
                report_path,
                pagesize=A4,
                rightMargin=15 * mm,
                leftMargin=15 * mm,
                topMargin=15 * mm,
                bottomMargin=15 * mm,
                title="OS Sentinel System Report",
                author="OS Sentinel",
            )

            story = []
            story.append(Paragraph("OS SENTINEL", title_style))
            story.append(Paragraph(
                "Intelligent Process Behavioral Profiling and Anomaly Detection",
                ParagraphStyle("Subtitle", parent=styles["BodyText"], alignment=TA_CENTER, fontSize=10)
            ))
            story.append(Spacer(1, 8))
            story.append(Paragraph(
                f"Report generated: {timestamp.strftime('%Y-%m-%d %H:%M:%S')}",
                small_style,
            ))

            story.append(Paragraph("1. Current System Overview", heading_style))
            overview = [
                ["Metric", "Current Value"],
                ["CPU Usage", f"{getattr(self, 'current_cpu_usage', 0.0):.1f}%"],
                ["RAM Usage", f"{getattr(self, 'current_ram_usage', 0.0):.1f}%"],
                ["Disk Usage", f"{getattr(self, 'current_disk_usage', 0.0):.1f}%"],
                ["Running Processes", str(getattr(self, 'current_process_count', 0))],
                ["Connected Devices", str(self.current_device_count)],
                ["Recent File Events (1 min)", str(self.recent_file_count)],
            ]
            story.append(self._make_report_table(overview, [55 * mm, 55 * mm]))

            story.append(Paragraph("2. Database Summary", heading_style))
            db_summary = [
                ["Dataset", "Records"],
                ["Process History", str(process_history_count)],
                ["File Activity", str(file_activity_count)],
                ["Alerts", str(alert_count)],
                ["Process-File Correlations", str(correlation_count)],
                ["Device Activity", str(device_activity_count)],
            ]
            story.append(self._make_report_table(db_summary, [65 * mm, 45 * mm]))

            story.append(Paragraph("3. Alerts", heading_style))
            alert_rows = [["Time", "Level", "Process", "PID", "Reason"]]
            alert_rows.extend([
                [r[0], r[1], r[2], str(r[3]), Paragraph(str(r[4]), small_style)]
                for r in alerts
            ])
            story.append(self._make_report_table(alert_rows, [30 * mm, 18 * mm, 34 * mm, 18 * mm, 60 * mm]))

            story.append(PageBreak())
            story.append(Paragraph("4. File Activity", heading_style))
            file_rows = [["Time", "Event", "File Path"]]
            file_rows.extend([
                [r[0], r[1], Paragraph(str(r[2]), small_style)]
                for r in files
            ])
            story.append(self._make_report_table(file_rows, [35 * mm, 25 * mm, 100 * mm]))

            story.append(Paragraph("5. Device Activity", heading_style))
            device_rows = [["Time", "Event", "Device", "Device ID"]]
            device_rows.extend([
                [r[0], r[1], Paragraph(str(r[2]), small_style), Paragraph(str(r[3]), small_style)]
                for r in devices
            ])
            story.append(self._make_report_table(device_rows, [30 * mm, 22 * mm, 48 * mm, 60 * mm]))

            story.append(Paragraph("6. Process-File Correlation", heading_style))
            corr_rows = [["Time", "Process", "PID", "Monitored File"]]
            corr_rows.extend([
                [r[0], r[1], str(r[2]), Paragraph(str(r[3]), small_style)]
                for r in correlations
            ])
            story.append(self._make_report_table(corr_rows, [30 * mm, 38 * mm, 18 * mm, 74 * mm]))

            story.append(Paragraph("7. Top Process Behavioral Profiles", heading_style))
            profile_rows = [["Process", "Samples", "Avg CPU", "Avg RAM"]]
            profile_rows.extend([
                [r[0], str(r[1]), f"{(r[2] or 0):.1f}%", f"{(r[3] or 0):.1f} MB"]
                for r in profiles
            ])
            story.append(self._make_report_table(profile_rows, [70 * mm, 25 * mm, 30 * mm, 35 * mm]))

            story.append(Spacer(1, 8))
            story.append(Paragraph(
                "Note: Process-file correlation represents currently observed open-file evidence. "
                "It does not by itself prove that a process created, modified, renamed, or deleted a file.",
                small_style,
            ))

            doc.build(story)

            self._show_report_created(report_path)

        except Exception as error:
            QMessageBox.critical(
                self,
                "Report Generation Error",
                f"Could not generate the PDF report.\n\n{error}",
            )

    @staticmethod
    def _make_report_table(data, widths):
        table = Table(data, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#404040")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.lightgrey]),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return table

    def _show_report_created(self, report_path):
        box = QMessageBox(self)
        box.setWindowTitle("OS Sentinel Report")
        box.setText("PDF report generated successfully.")
        box.setInformativeText(report_path)
        open_button = box.addButton("Open Report", QMessageBox.AcceptRole)
        box.addButton(QMessageBox.Ok)
        box.exec()
        if box.clickedButton() is open_button:
            try:
                os.startfile(report_path)
            except Exception as error:
                QMessageBox.information(
                    self,
                    "Report Location",
                    f"Report saved here:\n\n{report_path}\n\nCould not open automatically: {error}",
                )

    # =====================================================
    # CLOSE SAFELY
    # =====================================================

    def closeEvent(
        self,
        event
    ):

        if self.alert_dialog is not None:
            self.alert_dialog.close()

        self.monitor_thread.stop()

        self.file_monitor_thread.stop()

        self.monitor_thread.wait(
            3000
        )

        self.file_monitor_thread.wait(
            3000
        )

        event.accept()


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":

    app = QApplication(
        sys.argv
    )

    window = OSSentinel()

    window.show()

    sys.exit(
        app.exec()
    )