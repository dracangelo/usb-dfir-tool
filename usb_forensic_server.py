#!/usr/bin/env python3
"""
USB Forensic Toolkit - Flask Backend Server
Wraps USBDeviceTracker and exposes a REST API + SSE stream
"""

import os
import sys
import json
import time
import queue
import threading
import signal
from datetime import datetime
from pathlib import Path
from collections import defaultdict

# ── Dependency guards ────────────────────────────────────────────────────────
try:
    import psutil
except ImportError:
    print("pip install psutil --break-system-packages")
    sys.exit(1)

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("pip install watchdog --break-system-packages")
    sys.exit(1)

try:
    from flask import Flask, jsonify, Response, send_from_directory
    from flask_cors import CORS
except ImportError:
    print("pip install flask flask-cors --break-system-packages")
    sys.exit(1)

# ── Re-use core classes from original toolkit (copy-pasted & lightly adapted) ─

class USBDevice:
    def __init__(self, device_path, mount_point, device_name, size):
        self.device_path = device_path
        self.mount_point = mount_point
        self.device_name = device_name
        self.size = size
        self.insertion_time = datetime.now()
        self.removal_time = None
        self.file_operations = []

    def to_dict(self):
        return {
            "device_path": self.device_path,
            "mount_point": self.mount_point,
            "device_name": self.device_name,
            "size": self.size,
            "size_human": _fmt_bytes(self.size),
            "insertion_time": self.insertion_time.isoformat(),
            "removal_time": self.removal_time.isoformat() if self.removal_time else None,
            "file_operations_count": len(self.file_operations),
        }


def _fmt_bytes(n):
    for u in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def _fmt_dur(secs):
    h, r = divmod(int(secs), 3600)
    m, s = divmod(r, 60)
    return f"{h}h {m}m {s}s" if h else (f"{m}m {s}s" if m else f"{s}s")


import hashlib

class FileOpHandler(FileSystemEventHandler):
    def __init__(self, mount_point, tracker):
        super().__init__()
        self.mount_point = mount_point
        self.tracker = tracker

    def _hash(self, path):
        try:
            if os.path.isfile(path):
                h = hashlib.sha256()
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(4096), b""):
                        h.update(chunk)
                return h.hexdigest()
        except Exception:
            pass
        return None

    def _emit(self, op):
        self.tracker.log_operation(self.mount_point, op)

    def on_created(self, event):
        self._emit({
            "timestamp": datetime.now().isoformat(),
            "operation": "FILE_CREATED" if not event.is_directory else "FOLDER_CREATED",
            "path": event.src_path,
            "type": "directory" if event.is_directory else "file",
            "hash": None if event.is_directory else self._hash(event.src_path),
        })

    def on_modified(self, event):
        if not event.is_directory:
            self._emit({
                "timestamp": datetime.now().isoformat(),
                "operation": "FILE_MODIFIED",
                "path": event.src_path,
                "type": "file",
                "hash": self._hash(event.src_path),
            })

    def on_deleted(self, event):
        self._emit({
            "timestamp": datetime.now().isoformat(),
            "operation": "FILE_DELETED" if not event.is_directory else "FOLDER_DELETED",
            "path": event.src_path,
            "type": "directory" if event.is_directory else "file",
            "hash": None,
        })

    def on_moved(self, event):
        self._emit({
            "timestamp": datetime.now().isoformat(),
            "operation": "FILE_MOVED" if not event.is_directory else "FOLDER_MOVED",
            "path": event.src_path,
            "dest_path": event.dest_path,
            "type": "directory" if event.is_directory else "file",
            "hash": None if event.is_directory else self._hash(event.dest_path),
        })


class USBTracker:
    def __init__(self, log_dir="usb_forensics_logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        self.current_devices = {}   # mount_point -> USBDevice
        self.all_devices = []
        self.observers = {}
        self.stats = defaultdict(int)
        self.running = False
        # SSE event queue (broadcast to all connected clients)
        self.event_queues: list[queue.Queue] = []
        self._lock = threading.Lock()

    # ── SSE helpers ─────────────────────────────────────────────────────────

    def subscribe(self):
        q = queue.Queue(maxsize=256)
        with self._lock:
            self.event_queues.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            self.event_queues.remove(q)

    def _broadcast(self, event_type, data):
        msg = {"type": event_type, "data": data, "ts": datetime.now().isoformat()}
        with self._lock:
            for q in self.event_queues:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass

    # ── Device detection ────────────────────────────────────────────────────

    def get_usb_devices(self):
        devices = []
        try:
            for p in psutil.disk_partitions():
                is_usb = False
                if sys.platform.startswith("linux"):
                    is_usb = "/media" in p.mountpoint or "/mnt" in p.mountpoint
                elif sys.platform.startswith("win"):
                    is_usb = "removable" in p.opts.lower()
                elif sys.platform == "darwin":
                    is_usb = "/Volumes" in p.mountpoint

                if is_usb:
                    try:
                        usage = psutil.disk_usage(p.mountpoint)
                        devices.append(USBDevice(
                            device_path=p.device,
                            mount_point=p.mountpoint,
                            device_name=os.path.basename(p.mountpoint) or p.device,
                            size=usage.total,
                        ))
                    except (PermissionError, OSError):
                        pass
        except Exception:
            pass
        return devices

    def check_devices(self):
        current = self.get_usb_devices()
        cur_mounts = {d.mount_point for d in current}
        tracked = set(self.current_devices.keys())

        for dev in current:
            if dev.mount_point not in tracked:
                self._on_inserted(dev)

        for mp in tracked - cur_mounts:
            self._on_removed(mp)

    def _on_inserted(self, device):
        self.current_devices[device.mount_point] = device
        self.all_devices.append(device)
        self.stats["devices_inserted"] += 1
        self._start_watch(device.mount_point)
        self._broadcast("device_inserted", device.to_dict())

    def _on_removed(self, mount_point):
        if mount_point in self.current_devices:
            dev = self.current_devices.pop(mount_point)
            dev.removal_time = datetime.now()
            self.stats["devices_removed"] += 1
            self._stop_watch(mount_point)
            self._save_log(dev)
            self._broadcast("device_removed", dev.to_dict())

    def _start_watch(self, mp):
        if mp in self.observers:
            return
        try:
            handler = FileOpHandler(mp, self)
            obs = Observer()
            obs.schedule(handler, mp, recursive=True)
            obs.start()
            self.observers[mp] = obs
        except Exception as e:
            print(f"[tracker] watch error {mp}: {e}")

    def _stop_watch(self, mp):
        if mp in self.observers:
            self.observers.pop(mp).stop()

    def log_operation(self, mount_point, op):
        if mount_point in self.current_devices:
            self.current_devices[mount_point].file_operations.append(op)
        self.stats[op["operation"]] += 1
        self._broadcast("file_op", op)

    def _save_log(self, device):
        ts = device.insertion_time.strftime("%Y%m%d_%H%M%S")
        name = "".join(c if c.isalnum() else "_" for c in device.device_name)
        path = self.log_dir / f"device_{name}_{ts}.json"
        try:
            with open(path, "w") as f:
                data = device.to_dict()
                data["file_operations"] = device.file_operations
                json.dump(data, f, indent=2)
        except Exception as e:
            print(f"[tracker] log save error: {e}")

    # ── Public API helpers ───────────────────────────────────────────────────

    def get_stats(self):
        return {
            "devices_inserted": self.stats["devices_inserted"],
            "devices_removed": self.stats["devices_removed"],
            "currently_connected": len(self.current_devices),
            "FILE_CREATED": self.stats["FILE_CREATED"],
            "FILE_MODIFIED": self.stats["FILE_MODIFIED"],
            "FILE_DELETED": self.stats["FILE_DELETED"],
            "FILE_MOVED": self.stats["FILE_MOVED"],
            "FOLDER_CREATED": self.stats["FOLDER_CREATED"],
            "FOLDER_DELETED": self.stats["FOLDER_DELETED"],
        }

    def get_recent_ops(self, limit=100):
        ops = []
        for dev in self.all_devices:
            ops.extend(dev.file_operations)
        ops.sort(key=lambda x: x["timestamp"], reverse=True)
        return ops[:limit]

    def run_background(self):
        """Start polling loop in a daemon thread."""
        self.running = True
        def _loop():
            while self.running:
                self.check_devices()
                time.sleep(2)
        t = threading.Thread(target=_loop, daemon=True)
        t.start()


# ── Flask app ────────────────────────────────────────────────────────────────

tracker = USBTracker()
app = Flask(__name__, static_folder="usb_dashboard_dist", static_url_path="")
CORS(app)


@app.route("/api/devices")
def api_devices():
    return jsonify([d.to_dict() for d in tracker.current_devices.values()])


@app.route("/api/devices/history")
def api_history():
    return jsonify([d.to_dict() for d in tracker.all_devices])


@app.route("/api/stats")
def api_stats():
    return jsonify(tracker.get_stats())


@app.route("/api/events/recent")
def api_recent():
    limit = int(app.request.args.get("limit", 100)) if hasattr(app, "request") else 100
    from flask import request
    limit = int(request.args.get("limit", 100))
    return jsonify(tracker.get_recent_ops(limit))


@app.route("/api/logs")
def api_logs():
    logs = sorted(tracker.log_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return jsonify([p.name for p in logs[:50]])


@app.route("/api/logs/<filename>")
def api_log_file(filename):
    return send_from_directory(str(tracker.log_dir.absolute()), filename)


@app.route("/api/stream")
def api_stream():
    """Server-Sent Events endpoint for real-time updates."""
    q = tracker.subscribe()

    def generate():
        try:
            yield "data: {\"type\":\"connected\"}\n\n"
            while True:
                try:
                    msg = q.get(timeout=30)
                    yield f"data: {json.dumps(msg)}\n\n"
                except queue.Empty:
                    yield ": heartbeat\n\n"
        except GeneratorExit:
            tracker.unsubscribe(q)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_spa(path):
    dist = Path(app.static_folder)
    if path and (dist / path).exists():
        return send_from_directory(app.static_folder, path)
    index = dist / "index.html"
    if index.exists():
        return send_from_directory(app.static_folder, "index.html")
    return jsonify({"status": "USB Forensic API running", "docs": "/api/stats"}), 200


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if sys.platform.startswith("linux") and os.geteuid() != 0:
        print("⚠  Running without root — some mounts may be invisible. Try: sudo python3 usb_forensic_server.py")

    tracker.run_background()

    def _shutdown(sig, frame):
        tracker.running = False
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print("🔌 USB Forensic Server starting on http://0.0.0.0:5050")
    app.run(host="0.0.0.0", port=5050, debug=False, threaded=True)
