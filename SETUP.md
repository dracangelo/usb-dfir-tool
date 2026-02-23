# USB Forensic Toolkit — Frontend + Autostart Setup Guide

## What you'll have after this setup

```
usb_forensic_server.py   ← Flask API + background tracker (replaces the old CLI script)
usb_forensic_dashboard   ← React dashboard (runs in your browser)
usb_forensics_logs/      ← JSON logs auto-saved per device
```

---

## 1. Install Python dependencies

```bash
pip install flask flask-cors psutil watchdog --break-system-packages
```

---

## 2. Run the server (one-off test)

```bash
# Linux/macOS — root needed to see all USB mounts
sudo python3 usb_forensic_server.py
```

Open your browser at **http://localhost:5050**

The API endpoints available:

| Endpoint | Description |
|---|---|
| `GET /api/stats` | Aggregated counters |
| `GET /api/devices` | Currently connected devices |
| `GET /api/devices/history` | All devices seen this session |
| `GET /api/events/recent?limit=N` | Last N file operations |
| `GET /api/logs` | List of saved JSON log files |
| `GET /api/logs/<filename>` | Download a log file |
| `GET /api/stream` | SSE stream for real-time events |

---

## 3. React dashboard (Vite project)

### One-time setup

```bash
npm create vite@latest usb-dashboard -- --template react
cd usb-dashboard
npm install
```

Copy `usb_forensic_dashboard.jsx` → `usb-dashboard/src/App.jsx`
(overwrite the default App.jsx)

```bash
npm run dev          # dev mode — http://localhost:5173
npm run build        # production build → dist/
```

If you want Flask to serve the built frontend directly:

```bash
cp -r dist/ ../usb_dashboard_dist/   # next to usb_forensic_server.py
```

Then visit **http://localhost:5050** — Flask will serve the React app + API from one port.

---

## 4. Autostart — run in the background automatically

### Option A: systemd (Linux — recommended)

Create `/etc/systemd/system/usb-forensic.service`:

```ini
[Unit]
Description=USB Forensic Monitor
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/usb_forensic/usb_forensic_server.py
WorkingDirectory=/opt/usb_forensic
Restart=always
RestartSec=5
# Run as root so all USB mounts are visible
User=root

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo mkdir -p /opt/usb_forensic
sudo cp usb_forensic_server.py /opt/usb_forensic/
sudo systemctl daemon-reload
sudo systemctl enable usb-forensic
sudo systemctl start usb-forensic

# Check logs
sudo journalctl -u usb-forensic -f
```

---

### Option B: launchd (macOS)

Create `~/Library/LaunchAgents/com.usb.forensic.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.usb.forensic</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>/Users/YOUR_USER/usb_forensic_server.py</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/tmp/usb_forensic.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/usb_forensic_err.log</string>
</dict>
</plist>
```

```bash
launchctl load ~/Library/LaunchAgents/com.usb.forensic.plist
launchctl start com.usb.forensic
```

---

### Option C: cron (simple fallback — any OS)

⚠ Cron is **not ideal** for long-running servers because it won't restart on crash.
Use it only if systemd/launchd isn't available.

Add to crontab (`sudo crontab -e`):

```cron
@reboot /usr/bin/python3 /opt/usb_forensic/usb_forensic_server.py >> /var/log/usb_forensic.log 2>&1
```

---

## 5. Architecture overview

```
┌─────────────────────────────────────┐
│         usb_forensic_server.py      │
│                                     │
│  USBTracker (background thread)     │
│    └─ polls psutil every 2s         │
│    └─ watchdog per mount point      │
│    └─ broadcasts via SSE queues     │
│                                     │
│  Flask HTTP server                  │
│    ├─ /api/*          REST JSON     │
│    └─ /api/stream     SSE stream    │
└──────────────┬──────────────────────┘
               │  HTTP
┌──────────────▼──────────────────────┐
│   React Dashboard (browser)         │
│    ├─ Stats bar                     │
│    ├─ Active devices                │
│    ├─ Live event feed (SSE)         │
│    ├─ Device history                │
│    └─ Log file browser              │
└─────────────────────────────────────┘
```

---

## Notes

- **Permissions**: on Linux, run as root (`sudo`) so `/media` and `/mnt` mounts are fully visible.
- **Windows**: the server detects `removable` drives via psutil automatically — no sudo needed.
- **macOS**: USB drives appear under `/Volumes` — the server handles this automatically.
- **Logs**: JSON device logs are saved in `./usb_forensics_logs/` next to the server script. Each device gets its own file when it's removed.
- **CORS**: Flask-CORS is enabled so the React dev server (port 5173) can talk to the API (port 5050) during development.
