# USB Forensic Analysis & Incident Response Toolkit

A comprehensive Python-based toolkit for USB device monitoring, forensic analysis, and incident response. This tool automatically detects USB device insertion/removal and tracks all file operations in real-time.

## Features

### 🔍 USB Device Detection
- **Automatic Detection**: Monitors for USB device insertion and removal
- **Device Information**: Captures device path, mount point, name, and size
- **Timestamp Tracking**: Records exact insertion and removal times
- **Connection Duration**: Calculates how long each device was connected

### 📁 File Operation Monitoring
- **Real-time Tracking**: Monitors all file system operations on USB devices
- **Comprehensive Coverage**:
  - New file creation
  - New folder creation
  - File modifications
  - File deletions
  - Folder deletions
  - File/folder moves and renames

### 🔐 Forensic Features
- **SHA-256 Hashing**: Automatic hash calculation for all files
- **Detailed Logging**: Both console and file-based logging
- **Operation Timestamps**: Precise timing for all events
- **Device History**: Complete historical record of all devices

### 📊 Reporting
- **Terminal Output**: Color-coded real-time monitoring display
- **Log Files**: Detailed JSON logs for each device
- **Summary Reports**: Comprehensive analysis reports with statistics
- **Operation Statistics**: Counts of all file operations by type

## Installation

### Prerequisites
- Python 3.6 or higher
- Root/Administrator privileges (recommended for full functionality)

### Required Python Packages

```bash
# Install required packages
pip install psutil watchdog --break-system-packages

# Or if you have a virtual environment:
pip install psutil watchdog
```

### Quick Start

```bash
# Clone or download the toolkit
wget (https://github.com/dracangelo/usb-dfir-tool)

# Make it executable (Linux/Mac)
chmod +x usb_forensic_toolkit.py

# Run the toolkit
sudo python3 usb_forensic_toolkit.py
```

## Usage

### Basic Usage

```bash
# Run with root privileges (recommended)
sudo python3 usb_forensic_toolkit.py

# Run without root (limited functionality)
python3 usb_forensic_toolkit.py
```

### What Happens When You Run It

1. **Startup**: The toolkit initializes and scans for existing USB devices
2. **Monitoring**: Continuously monitors for USB device changes
3. **Logging**: All events are logged to both console and log files
4. **Real-time Display**: File operations appear in color-coded format
5. **Shutdown**: Press Ctrl+C to stop and generate a summary report

### Output Locations

All logs and reports are saved in the `usb_forensics_logs/` directory:

```
usb_forensics_logs/
├── usb_forensics_YYYYMMDD_HHMMSS.log          # Main log file
├── device_DeviceName_YYYYMMDD_HHMMSS.json     # Per-device JSON logs
└── summary_report_YYYYMMDD_HHMMSS.txt         # Summary report
```

## Terminal Output Examples

### Device Insertion
```
================================================================================
USB DEVICE INSERTED
================================================================================
Device Path: /dev/sdb1
Mount Point: /media/user/USB_DRIVE
Device Name: USB_DRIVE
Size: 15.23 GB
Time: 2024-02-11 14:30:45
================================================================================
```

### File Operations
```
[2024-02-11T14:31:12] FILE_CREATED: /media/user/USB_DRIVE/documents/report.pdf
[2024-02-11T14:31:45] FOLDER_CREATED: /media/user/USB_DRIVE/backup
[2024-02-11T14:32:03] FILE_MODIFIED: /media/user/USB_DRIVE/data.xlsx
[2024-02-11T14:32:15] FILE_DELETED: /media/user/USB_DRIVE/temp.txt
[2024-02-11T14:32:30] FILE_MOVED: /media/user/USB_DRIVE/old.doc -> /media/user/USB_DRIVE/new.doc
```

### Device Removal
```
================================================================================
USB DEVICE REMOVED
================================================================================
Device Path: /dev/sdb1
Mount Point: /media/user/USB_DRIVE
Device Name: USB_DRIVE
Connected Duration: 5m 23s
File Operations: 47
================================================================================
```

## Log File Formats

### Main Log File (*.log)
Standard logging format with timestamps:
```
2024-02-11 14:30:45,123 - INFO - USB Device Inserted: USB_DRIVE at /media/user/USB_DRIVE
2024-02-11 14:31:12,456 - INFO - FILE_CREATED: /media/user/USB_DRIVE/documents/report.pdf
```

### Device Log (*.json)
Detailed JSON format for each device:
```json
{
  "device_path": "/dev/sdb1",
  "mount_point": "/media/user/USB_DRIVE",
  "device_name": "USB_DRIVE",
  "size": 16356769792,
  "insertion_time": "2024-02-11T14:30:45.123456",
  "removal_time": "2024-02-11T14:36:08.789012",
  "file_operations_count": 47,
  "file_operations": [
    {
      "timestamp": "2024-02-11T14:31:12.345678",
      "operation": "FILE_CREATED",
      "path": "/media/user/USB_DRIVE/documents/report.pdf",
      "type": "file",
      "hash": "a1b2c3d4e5f6..."
    }
  ]
}
```

### Summary Report (*.txt)
Human-readable summary with statistics:
```
================================================================================
USB FORENSIC ANALYSIS - SUMMARY REPORT
================================================================================

Report Generated: 2024-02-11 15:00:00

STATISTICS
--------------------------------------------------------------------------------
Total Devices Inserted: 3
Total Devices Removed: 2
Currently Connected: 1

FILE OPERATIONS
--------------------------------------------------------------------------------
Files Created: 45
Files Modified: 23
Files Deleted: 12
Files Moved: 8
Folders Created: 5
Folders Deleted: 2
Folders Moved: 1
```

## Color Coding

The terminal output uses color coding for easy identification:

- 🟢 **Green**: Device insertion, file/folder creation
- 🟡 **Yellow**: File modifications
- 🔴 **Red**: Device removal, file/folder deletion
- 🔵 **Cyan**: File/folder moves, general information

## Advanced Features

### SHA-256 Hash Calculation
Every file operation automatically calculates and stores the SHA-256 hash, useful for:
- File integrity verification
- Malware detection
- Chain of custody in forensic investigations

### Operation Types Tracked
1. `FILE_CREATED` - New file added
2. `FILE_MODIFIED` - Existing file changed
3. `FILE_DELETED` - File removed
4. `FILE_MOVED` - File renamed or relocated
5. `FOLDER_CREATED` - New directory created
6. `FOLDER_DELETED` - Directory removed
7. `FOLDER_MOVED` - Directory renamed or relocated

## Platform Support

### Linux
- Full support with root privileges
- Monitors `/media` and `/mnt` mount points
- Recommended: Run with `sudo`

### Windows
- Supports removable drives
- Monitors all drive letters
- Recommended: Run as Administrator

### macOS
- Limited support (psutil compatibility)
- May require additional permissions

## Security Considerations

1. **Permissions**: Running with elevated privileges gives complete access to USB devices
2. **Log Security**: Protect log files as they contain sensitive file operation data
3. **Hash Verification**: Use generated hashes to verify file integrity
4. **Privacy**: Be aware that the tool tracks all file operations in detail

## Incident Response Use Cases

### Data Exfiltration Detection
- Monitor for large file copies to USB devices
- Track creation of archive files (zip, tar, etc.)
- Identify sensitive file access patterns

### Malware Analysis
- Detect suspicious file creation on USB devices
- Track file hash changes
- Monitor for auto-run file creation

### Policy Compliance
- Verify allowed/prohibited USB device usage
- Audit file transfers
- Generate compliance reports

### Forensic Investigation
- Timeline reconstruction
- Chain of custody documentation
- Evidence collection

## Troubleshooting

### Common Issues

**Issue**: No devices detected
- **Solution**: Ensure USB devices are properly mounted
- **Linux**: Check `/media` and `/mnt` directories
- **Windows**: Verify drive letter assignment

**Issue**: Permission errors
- **Solution**: Run with elevated privileges
- **Linux**: Use `sudo`
- **Windows**: Run as Administrator

**Issue**: Missing modules
- **Solution**: Install required packages
```bash
pip install psutil watchdog --break-system-packages
```

**Issue**: No file operations logged
- **Solution**: Verify the device is mounted and accessible
- Check file system permissions

## Performance Considerations

- **CPU Usage**: Minimal (2-5% during active file operations)
- **Memory**: ~50-100 MB base + logs
- **Disk Space**: Varies based on activity (logs accumulate over time)
- **Monitoring Interval**: 2-second polling for device changes

## Best Practices

1. **Run Continuously**: Start the toolkit before any USB activity
2. **Regular Backups**: Archive logs periodically
3. **Log Review**: Regularly review summary reports
4. **Clean Shutdown**: Always use Ctrl+C for proper report generation
5. **Secure Storage**: Store logs in a secure location

## Limitations

- Cannot monitor encrypted USB devices (without decryption)
- Relies on OS-level mount detection
- May miss very rapid device insertions/removals
- File hashing may slow down for very large files

## Future Enhancements

Potential additions for future versions:
- Email alerts for suspicious activity
- Database storage for long-term analysis
- Web dashboard for remote monitoring
- Machine learning for anomaly detection
- Support for additional file systems

## License

This tool is provided for forensic analysis and incident response purposes.
Use responsibly and in accordance with applicable laws and regulations.

## Author

USB Forensic Analysis Toolkit v1.0

## Support

For issues or questions, review the troubleshooting section above.
