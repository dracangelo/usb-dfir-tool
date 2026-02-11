import psutil
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Set up logging to console and file
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(message)s',
    handlers=[
        logging.FileHandler("usb_forensic_log.txt"),
        logging.StreamHandler()
    ]
)

class USBEventHandler(FileSystemEventHandler):
    def __init__(self, mount_point):
        self.mount_point = mount_point
        self.created_count = 0
        self.modified_count = 0
        self.deleted_count = 0
        self.events = []  # Optional: store detailed events if needed for reports

    def on_created(self, event):
        self.created_count += 1
        item_type = 'directory' if event.is_directory else 'file'
        msg = f"Created {item_type}: {event.src_path}"
        logging.info(msg)
        self.events.append(msg)

    def on_modified(self, event):
        if event.is_directory:
            return  # Ignore directory modifications to avoid noise
        self.modified_count += 1
        msg = f"Modified file: {event.src_path}"
        logging.info(msg)
        self.events.append(msg)

    def on_deleted(self, event):
        self.deleted_count += 1
        item_type = 'directory' if event.is_directory else 'file'
        msg = f"Deleted {item_type}: {event.src_path}"
        logging.info(msg)
        self.events.append(msg)

def generate_summary(mount_point, handler):
    summary = (
        f"Summary Report for USB at {mount_point}:\n"
        f"  - Files/Folders Created: {handler.created_count}\n"
        f"  - Files Modified: {handler.modified_count}\n"
        f"  - Files/Folders Deleted: {handler.deleted_count}\n"
    )
    logging.info(summary)
    # Optionally, write to a separate report file
    with open(f"usb_report_{mount_point.replace('/', '_')}.txt", 'w') as report_file:
        report_file.write(summary)

def main():
    logging.info("Starting USB Forensic Analysis and Incident Response Toolkit...")
    known_partitions = set(p.mountpoint for p in psutil.disk_partitions())
    monitors = {}  # mount_point: (observer, handler)

    try:
        while True:
            current_partitions = set(p.mountpoint for p in psutil.disk_partitions())
            new_mounts = current_partitions - known_partitions
            removed_mounts = known_partitions - current_partitions

            for mp in new_mounts:
                # Check if it's likely a removable USB (basic filter: exclude system drives)
                disk = psutil.disk_usage(mp)
                if disk.total > 0 and 'removable' in psutil.disk_partitions()[list(current_partitions).index(mp)].opts.lower():
                    logging.info(f"Detected USB insertion at mount point: {mp}")
                    handler = USBEventHandler(mp)
                    observer = Observer()
                    observer.schedule(handler, mp, recursive=True)
                    observer.start()
                    monitors[mp] = (observer, handler)
                else:
                    logging.info(f"Ignoring non-removable mount: {mp}")

            for mp in removed_mounts:
                logging.info(f"Detected USB removal from mount point: {mp}")
                if mp in monitors:
                    observer, handler = monitors[mp]
                    observer.stop()
                    observer.join()
                    generate_summary(mp, handler)
                    del monitors[mp]

            known_partitions = current_partitions
            time.sleep(5)  # Poll every 5 seconds
    except KeyboardInterrupt:
        logging.info("Shutting down toolkit...")
        for mp in list(monitors.keys()):
            observer, handler = monitors[mp]
            observer.stop()
            observer.join()
            generate_summary(mp, handler)
            del monitors[mp]
    finally:
        logging.info("Toolkit shutdown complete.")

if __name__ == "__main__":
    main()
