import time

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from database import save_file_activity


class FileActivityHandler(FileSystemEventHandler):

    def on_created(self, event):

        if not event.is_directory:

            print("FILE CREATED:")
            print(event.src_path)

            save_file_activity(
                "CREATED",
                event.src_path
            )

    def on_modified(self, event):

        if not event.is_directory:

            print("FILE MODIFIED:")
            print(event.src_path)

            save_file_activity(
                "MODIFIED",
                event.src_path
            )

    def on_deleted(self, event):

        if not event.is_directory:

            print("FILE DELETED:")
            print(event.src_path)

            save_file_activity(
                "DELETED",
                event.src_path
            )

    def on_moved(self, event):

        if not event.is_directory:

            print("FILE RENAMED:")
            print(event.src_path)

            print("TO:")
            print(event.dest_path)

            save_file_activity(
                "RENAMED",
                f"{event.src_path} -> {event.dest_path}"
            )


# =========================================================
# FOLDER TO MONITOR
# =========================================================

folder_to_watch = (
    r"C:\Users\gsp56\OneDrive\Documents\Desktop"
    r"\OS-Sentinel\OS-Sentinel-Test"
)


# =========================================================
# START FILE MONITOR
# =========================================================

event_handler = FileActivityHandler()

observer = Observer()

observer.schedule(
    event_handler,
    folder_to_watch,
    recursive=True
)

observer.start()


print("================================")
print("OS SENTINEL FILE MONITOR")
print("================================")

print("Watching:")
print(folder_to_watch)

print()

print("File events will be stored")
print("in os_sentinel.db")

print()

print("Press CTRL+C to stop.")

print("================================")


try:

    while True:

        time.sleep(1)

except KeyboardInterrupt:

    print()
    print("Stopping file monitor...")

    observer.stop()


observer.join()

print("File monitor stopped.")