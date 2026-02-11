#!/usr/bin/env python3
"""
USB Forensic Analysis and Incident Response Toolkit
Monitors USB device insertion/removal and tracks file operations
"""

import os
import sys
import time
import json
import hashlib
import logging
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import threading
import signal

# Check for required modules and provide installation guidance
try:
    import psutil
except ImportError:
    print("Error: psutil module not found. Install it with: pip install psutil --break-system-packages")
    sys.exit(1)

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("Error: watchdog module not found. Install it with: pip install watchdog --break-system-packages")
    sys.exit(1)


class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


class USBDevice:
    """Represents a USB storage device"""
    def __init__(self, device_path, mount_point, device_name, size):
        self.device_path = device_path
        self.mount_point = mount_point
        self.device_name = device_name
        self.size = size
        self.insertion_time = datetime.now()
        self.removal_time = None
        self.file_operations = []
        self.file_hashes = {}
        
    def to_dict(self):
        """Convert device info to dictionary"""
        return {
            'device_path': self.device_path,
            'mount_point': self.mount_point,
            'device_name': self.device_name,
            'size': self.size,
            'insertion_time': self.insertion_time.isoformat(),
            'removal_time': self.removal_time.isoformat() if self.removal_time else None,
            'file_operations_count': len(self.file_operations),
            'file_operations': self.file_operations
        }


class FileOperationHandler(FileSystemEventHandler):
    """Handles file system events for USB devices"""
    
    def __init__(self, mount_point, device_tracker):
        super().__init__()
        self.mount_point = mount_point
        self.device_tracker = device_tracker
        self.logger = logging.getLogger('USBForensics')
        
    def on_created(self, event):
        """Handle file/directory creation"""
        if not event.is_directory:
            operation = {
                'timestamp': datetime.now().isoformat(),
                'operation': 'FILE_CREATED',
                'path': event.src_path,
                'type': 'file',
                'hash': self._calculate_hash(event.src_path)
            }
        else:
            operation = {
                'timestamp': datetime.now().isoformat(),
                'operation': 'FOLDER_CREATED',
                'path': event.src_path,
                'type': 'directory',
                'hash': None
            }
        
        self.device_tracker.log_operation(self.mount_point, operation)
        self._print_operation(operation)
        
    def on_modified(self, event):
        """Handle file modification"""
        if not event.is_directory:
            operation = {
                'timestamp': datetime.now().isoformat(),
                'operation': 'FILE_MODIFIED',
                'path': event.src_path,
                'type': 'file',
                'hash': self._calculate_hash(event.src_path)
            }
            self.device_tracker.log_operation(self.mount_point, operation)
            self._print_operation(operation)
    
    def on_deleted(self, event):
        """Handle file/directory deletion"""
        if not event.is_directory:
            operation = {
                'timestamp': datetime.now().isoformat(),
                'operation': 'FILE_DELETED',
                'path': event.src_path,
                'type': 'file',
                'hash': None
            }
        else:
            operation = {
                'timestamp': datetime.now().isoformat(),
                'operation': 'FOLDER_DELETED',
                'path': event.src_path,
                'type': 'directory',
                'hash': None
            }
        
        self.device_tracker.log_operation(self.mount_point, operation)
        self._print_operation(operation)
    
    def on_moved(self, event):
        """Handle file/directory move/rename"""
        operation = {
            'timestamp': datetime.now().isoformat(),
            'operation': 'FILE_MOVED' if not event.is_directory else 'FOLDER_MOVED',
            'src_path': event.src_path,
            'dest_path': event.dest_path,
            'type': 'file' if not event.is_directory else 'directory',
            'hash': self._calculate_hash(event.dest_path) if not event.is_directory else None
        }
        
        self.device_tracker.log_operation(self.mount_point, operation)
        self._print_operation(operation)
    
    def _calculate_hash(self, filepath):
        """Calculate SHA-256 hash of a file"""
        try:
            if os.path.exists(filepath) and os.path.isfile(filepath):
                sha256_hash = hashlib.sha256()
                with open(filepath, "rb") as f:
                    for byte_block in iter(lambda: f.read(4096), b""):
                        sha256_hash.update(byte_block)
                return sha256_hash.hexdigest()
        except (PermissionError, OSError) as e:
            self.logger.warning(f"Could not hash file {filepath}: {e}")
        return None
    
    def _print_operation(self, operation):
        """Print file operation to console with color coding"""
        timestamp = operation['timestamp']
        op_type = operation['operation']
        
        # Color code based on operation type
        if 'CREATED' in op_type:
            color = Colors.OKGREEN
        elif 'MODIFIED' in op_type:
            color = Colors.WARNING
        elif 'DELETED' in op_type:
            color = Colors.FAIL
        elif 'MOVED' in op_type:
            color = Colors.OKCYAN
        else:
            color = Colors.ENDC
        
        # Format output
        if 'src_path' in operation:
            print(f"{color}[{timestamp}] {op_type}: {operation['src_path']} -> {operation['dest_path']}{Colors.ENDC}")
        else:
            print(f"{color}[{timestamp}] {op_type}: {operation['path']}{Colors.ENDC}")


class USBDeviceTracker:
    """Main class for tracking USB devices and file operations"""
    
    def __init__(self, log_dir="usb_forensics_logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Setup logging
        self.logger = self._setup_logging()
        
        # Track devices
        self.current_devices = {}  # mount_point -> USBDevice
        self.all_devices = []  # Historical record
        self.observers = {}  # mount_point -> Observer
        
        # Statistics
        self.stats = defaultdict(int)
        
        # Running flag
        self.running = False
        
    def _setup_logging(self):
        """Setup logging configuration"""
        log_file = self.log_dir / f"usb_forensics_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        
        # Create logger
        logger = logging.getLogger('USBForensics')
        logger.setLevel(logging.INFO)
        
        # File handler
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(logging.INFO)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        
        # Formatter
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)
        
        return logger
    
    def get_usb_devices(self):
        """Detect all currently connected USB storage devices"""
        usb_devices = []
        
        try:
            partitions = psutil.disk_partitions()
            
            for partition in partitions:
                # Look for removable devices
                # On Linux, USB devices are typically in /media or /mnt
                # On Windows, check for removable drives
                if sys.platform.startswith('linux'):
                    if '/media' in partition.mountpoint or '/mnt' in partition.mountpoint:
                        try:
                            usage = psutil.disk_usage(partition.mountpoint)
                            device = USBDevice(
                                device_path=partition.device,
                                mount_point=partition.mountpoint,
                                device_name=os.path.basename(partition.mountpoint),
                                size=usage.total
                            )
                            usb_devices.append(device)
                        except (PermissionError, OSError):
                            continue
                elif sys.platform.startswith('win'):
                    # On Windows, check if it's a removable drive
                    if 'removable' in partition.opts.lower():
                        try:
                            usage = psutil.disk_usage(partition.mountpoint)
                            device = USBDevice(
                                device_path=partition.device,
                                mount_point=partition.mountpoint,
                                device_name=partition.device,
                                size=usage.total
                            )
                            usb_devices.append(device)
                        except (PermissionError, OSError):
                            continue
        except Exception as e:
            self.logger.error(f"Error detecting USB devices: {e}")
        
        return usb_devices
    
    def start_monitoring(self, mount_point):
        """Start monitoring a USB device mount point"""
        if mount_point in self.observers:
            return
        
        try:
            event_handler = FileOperationHandler(mount_point, self)
            observer = Observer()
            observer.schedule(event_handler, mount_point, recursive=True)
            observer.start()
            
            self.observers[mount_point] = observer
            self.logger.info(f"Started monitoring: {mount_point}")
            
        except Exception as e:
            self.logger.error(f"Error starting monitoring for {mount_point}: {e}")
    
    def stop_monitoring(self, mount_point):
        """Stop monitoring a USB device mount point"""
        if mount_point in self.observers:
            observer = self.observers[mount_point]
            observer.stop()
            observer.join()
            del self.observers[mount_point]
            self.logger.info(f"Stopped monitoring: {mount_point}")
    
    def log_operation(self, mount_point, operation):
        """Log a file operation for a device"""
        if mount_point in self.current_devices:
            self.current_devices[mount_point].file_operations.append(operation)
            self.stats[operation['operation']] += 1
            self.logger.info(f"{operation['operation']}: {operation.get('path', operation.get('src_path'))}")
    
    def check_devices(self):
        """Check for new or removed USB devices"""
        current_usb = self.get_usb_devices()
        current_mounts = {dev.mount_point for dev in current_usb}
        tracked_mounts = set(self.current_devices.keys())
        
        # Detect new devices
        new_mounts = current_mounts - tracked_mounts
        for device in current_usb:
            if device.mount_point in new_mounts:
                self.on_device_inserted(device)
        
        # Detect removed devices
        removed_mounts = tracked_mounts - current_mounts
        for mount_point in removed_mounts:
            self.on_device_removed(mount_point)
    
    def on_device_inserted(self, device):
        """Handle USB device insertion"""
        self.current_devices[device.mount_point] = device
        self.all_devices.append(device)
        
        print(f"\n{Colors.OKGREEN}{Colors.BOLD}{'='*80}")
        print(f"USB DEVICE INSERTED")
        print(f"{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKCYAN}Device Path:{Colors.ENDC} {device.device_path}")
        print(f"{Colors.OKCYAN}Mount Point:{Colors.ENDC} {device.mount_point}")
        print(f"{Colors.OKCYAN}Device Name:{Colors.ENDC} {device.device_name}")
        print(f"{Colors.OKCYAN}Size:{Colors.ENDC} {self._format_bytes(device.size)}")
        print(f"{Colors.OKCYAN}Time:{Colors.ENDC} {device.insertion_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{Colors.BOLD}{'='*80}{Colors.ENDC}\n")
        
        self.logger.info(f"USB Device Inserted: {device.device_name} at {device.mount_point}")
        
        # Start monitoring
        self.start_monitoring(device.mount_point)
        self.stats['devices_inserted'] += 1
    
    def on_device_removed(self, mount_point):
        """Handle USB device removal"""
        if mount_point in self.current_devices:
            device = self.current_devices[mount_point]
            device.removal_time = datetime.now()
            
            # Stop monitoring
            self.stop_monitoring(mount_point)
            
            duration = (device.removal_time - device.insertion_time).total_seconds()
            
            print(f"\n{Colors.FAIL}{Colors.BOLD}{'='*80}")
            print(f"USB DEVICE REMOVED")
            print(f"{'='*80}{Colors.ENDC}")
            print(f"{Colors.OKCYAN}Device Path:{Colors.ENDC} {device.device_path}")
            print(f"{Colors.OKCYAN}Mount Point:{Colors.ENDC} {device.mount_point}")
            print(f"{Colors.OKCYAN}Device Name:{Colors.ENDC} {device.device_name}")
            print(f"{Colors.OKCYAN}Connected Duration:{Colors.ENDC} {self._format_duration(duration)}")
            print(f"{Colors.OKCYAN}File Operations:{Colors.ENDC} {len(device.file_operations)}")
            print(f"{Colors.BOLD}{'='*80}{Colors.ENDC}\n")
            
            self.logger.info(f"USB Device Removed: {device.device_name} from {mount_point}")
            
            # Save device log
            self._save_device_log(device)
            
            del self.current_devices[mount_point]
            self.stats['devices_removed'] += 1
    
    def _save_device_log(self, device):
        """Save detailed log for a device"""
        timestamp = device.insertion_time.strftime('%Y%m%d_%H%M%S')
        device_name_safe = "".join(c if c.isalnum() else "_" for c in device.device_name)
        log_file = self.log_dir / f"device_{device_name_safe}_{timestamp}.json"
        
        try:
            with open(log_file, 'w') as f:
                json.dump(device.to_dict(), f, indent=2)
            self.logger.info(f"Device log saved: {log_file}")
        except Exception as e:
            self.logger.error(f"Error saving device log: {e}")
    
    def generate_summary_report(self):
        """Generate a summary report of all USB activity"""
        report_file = self.log_dir / f"summary_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        with open(report_file, 'w') as f:
            f.write("="*80 + "\n")
            f.write("USB FORENSIC ANALYSIS - SUMMARY REPORT\n")
            f.write("="*80 + "\n\n")
            
            f.write(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            # Statistics
            f.write("STATISTICS\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Devices Inserted: {self.stats['devices_inserted']}\n")
            f.write(f"Total Devices Removed: {self.stats['devices_removed']}\n")
            f.write(f"Currently Connected: {len(self.current_devices)}\n\n")
            
            f.write("FILE OPERATIONS\n")
            f.write("-" * 80 + "\n")
            f.write(f"Files Created: {self.stats['FILE_CREATED']}\n")
            f.write(f"Files Modified: {self.stats['FILE_MODIFIED']}\n")
            f.write(f"Files Deleted: {self.stats['FILE_DELETED']}\n")
            f.write(f"Files Moved: {self.stats['FILE_MOVED']}\n")
            f.write(f"Folders Created: {self.stats['FOLDER_CREATED']}\n")
            f.write(f"Folders Deleted: {self.stats['FOLDER_DELETED']}\n")
            f.write(f"Folders Moved: {self.stats['FOLDER_MOVED']}\n\n")
            
            # Device details
            f.write("DEVICE HISTORY\n")
            f.write("=" * 80 + "\n\n")
            
            for idx, device in enumerate(self.all_devices, 1):
                f.write(f"Device #{idx}\n")
                f.write("-" * 80 + "\n")
                f.write(f"Device Path: {device.device_path}\n")
                f.write(f"Mount Point: {device.mount_point}\n")
                f.write(f"Device Name: {device.device_name}\n")
                f.write(f"Size: {self._format_bytes(device.size)}\n")
                f.write(f"Insertion Time: {device.insertion_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                
                if device.removal_time:
                    duration = (device.removal_time - device.insertion_time).total_seconds()
                    f.write(f"Removal Time: {device.removal_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Connected Duration: {self._format_duration(duration)}\n")
                else:
                    f.write("Removal Time: Still connected\n")
                
                f.write(f"Total File Operations: {len(device.file_operations)}\n\n")
                
                if device.file_operations:
                    f.write("File Operations:\n")
                    for op in device.file_operations[:20]:  # Show first 20 operations
                        f.write(f"  [{op['timestamp']}] {op['operation']}: ")
                        f.write(f"{op.get('path', op.get('src_path'))}\n")
                    
                    if len(device.file_operations) > 20:
                        f.write(f"  ... and {len(device.file_operations) - 20} more operations\n")
                
                f.write("\n")
        
        print(f"\n{Colors.OKGREEN}Summary report generated: {report_file}{Colors.ENDC}\n")
        self.logger.info(f"Summary report generated: {report_file}")
        return report_file
    
    def _format_bytes(self, bytes_value):
        """Format bytes to human-readable format"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_value < 1024.0:
                return f"{bytes_value:.2f} {unit}"
            bytes_value /= 1024.0
        return f"{bytes_value:.2f} PB"
    
    def _format_duration(self, seconds):
        """Format duration to human-readable format"""
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        secs = int(seconds % 60)
        
        if hours > 0:
            return f"{hours}h {minutes}m {secs}s"
        elif minutes > 0:
            return f"{minutes}m {secs}s"
        else:
            return f"{secs}s"
    
    def run(self):
        """Main monitoring loop"""
        self.running = True
        
        print(f"\n{Colors.HEADER}{Colors.BOLD}")
        print("="*80)
        print("USB FORENSIC ANALYSIS & INCIDENT RESPONSE TOOLKIT")
        print("="*80)
        print(f"{Colors.ENDC}")
        print(f"Log Directory: {self.log_dir.absolute()}")
        print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\n{Colors.WARNING}Monitoring for USB device activity...{Colors.ENDC}")
        print(f"{Colors.WARNING}Press Ctrl+C to stop and generate summary report{Colors.ENDC}\n")
        
        # Initial scan
        self.check_devices()
        
        try:
            while self.running:
                time.sleep(2)  # Check every 2 seconds
                self.check_devices()
                
        except KeyboardInterrupt:
            print(f"\n\n{Colors.WARNING}Shutting down...{Colors.ENDC}\n")
            self.shutdown()
    
    def shutdown(self):
        """Clean shutdown"""
        self.running = False
        
        # Stop all observers
        for mount_point in list(self.observers.keys()):
            self.stop_monitoring(mount_point)
        
        # Generate final report
        self.generate_summary_report()
        
        print(f"{Colors.OKGREEN}USB Forensic Toolkit stopped successfully{Colors.ENDC}\n")


def main():
    """Main entry point"""
    # Check if running with appropriate permissions
    if sys.platform.startswith('linux') and os.geteuid() != 0:
        print(f"{Colors.WARNING}Warning: Running without root privileges.{Colors.ENDC}")
        print(f"{Colors.WARNING}Some features may not work correctly.{Colors.ENDC}")
        print(f"{Colors.WARNING}Consider running with: sudo python3 {sys.argv[0]}{Colors.ENDC}\n")
    
    # Create tracker
    tracker = USBDeviceTracker()
    
    # Setup signal handler for clean shutdown
    def signal_handler(sig, frame):
        tracker.shutdown()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Run monitoring
    tracker.run()


if __name__ == "__main__":
    main()
