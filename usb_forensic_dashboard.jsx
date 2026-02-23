import { useState, useEffect, useRef, useCallback } from "react";

const API = "http://localhost:5050";

// ── Palette & helpers ────────────────────────────────────────────────────────

const OP_COLOR = {
  FILE_CREATED:  "#39ff14",
  FOLDER_CREATED:"#39ff14",
  FILE_MODIFIED: "#ffb800",
  FILE_DELETED:  "#ff3b3b",
  FOLDER_DELETED:"#ff3b3b",
  FILE_MOVED:    "#00d4ff",
  FOLDER_MOVED:  "#00d4ff",
};

const OP_ICON = {
  FILE_CREATED:   "+",
  FOLDER_CREATED: "+",
  FILE_MODIFIED:  "~",
  FILE_DELETED:   "✕",
  FOLDER_DELETED: "✕",
  FILE_MOVED:     "→",
  FOLDER_MOVED:   "→",
};

function fmtTime(iso) {
  const d = new Date(iso);
  return d.toLocaleTimeString("en-GB", { hour12: false });
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString("en-GB", { hour12: false });
}

function shortPath(p = "") {
  const parts = p.replace(/\\/g, "/").split("/");
  return parts.length > 3 ? "…/" + parts.slice(-2).join("/") : p;
}

// ── Sub-components ────────────────────────────────────────────────────────────

function StatBox({ label, value, accent }) {
  return (
    <div style={{
      border: `1px solid ${accent || "#333"}`,
      padding: "14px 20px",
      minWidth: 110,
      background: "#0d0d0d",
      position: "relative",
      overflow: "hidden",
    }}>
      <div style={{
        position: "absolute", top: 0, left: 0,
        width: 3, height: "100%", background: accent || "#333",
      }} />
      <div style={{ fontSize: 28, fontFamily: "'Courier Prime', monospace", color: accent || "#fff", fontWeight: 700, letterSpacing: -1 }}>
        {value ?? "—"}
      </div>
      <div style={{ fontSize: 10, color: "#555", letterSpacing: 2, textTransform: "uppercase", marginTop: 2 }}>
        {label}
      </div>
    </div>
  );
}

function DeviceCard({ device }) {
  const isConnected = !device.removal_time;
  return (
    <div style={{
      border: `1px solid ${isConnected ? "#39ff14" : "#2a2a2a"}`,
      padding: "16px 20px",
      background: isConnected ? "rgba(57,255,20,0.04)" : "#0a0a0a",
      position: "relative",
      marginBottom: 10,
      transition: "all 0.3s",
    }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <div style={{ fontSize: 14, color: isConnected ? "#39ff14" : "#555", fontFamily: "'Courier Prime', monospace", letterSpacing: 1 }}>
            {isConnected ? "● LIVE" : "○ REMOVED"}
          </div>
          <div style={{ fontSize: 18, color: "#fff", fontWeight: 700, marginTop: 4 }}>
            {device.device_name}
          </div>
          <div style={{ fontSize: 11, color: "#444", marginTop: 2 }}>{device.device_path}</div>
        </div>
        <div style={{ textAlign: "right" }}>
          <div style={{ fontSize: 11, color: "#555", letterSpacing: 1 }}>SIZE</div>
          <div style={{ fontSize: 16, color: "#00d4ff", fontFamily: "'Courier Prime', monospace" }}>{device.size_human}</div>
        </div>
      </div>
      <div style={{ marginTop: 12, display: "flex", gap: 24, fontSize: 11, color: "#444" }}>
        <span>MOUNT: <span style={{ color: "#666" }}>{device.mount_point}</span></span>
        <span>IN: <span style={{ color: "#666" }}>{fmtDate(device.insertion_time)}</span></span>
        {device.removal_time && <span>OUT: <span style={{ color: "#666" }}>{fmtDate(device.removal_time)}</span></span>}
        <span>OPS: <span style={{ color: "#ffb800" }}>{device.file_operations_count}</span></span>
      </div>
    </div>
  );
}

function EventRow({ op, isNew }) {
  const color = OP_COLOR[op.operation] || "#666";
  const icon = OP_ICON[op.operation] || "·";
  return (
    <div style={{
      display: "grid",
      gridTemplateColumns: "70px 24px 130px 1fr",
      gap: 10,
      padding: "5px 10px",
      borderBottom: "1px solid #111",
      background: isNew ? "rgba(255,255,255,0.03)" : "transparent",
      fontSize: 12,
      fontFamily: "'Courier Prime', monospace",
      alignItems: "center",
      transition: "background 1s",
    }}>
      <span style={{ color: "#333" }}>{fmtTime(op.timestamp)}</span>
      <span style={{ color, fontWeight: 700, textAlign: "center" }}>{icon}</span>
      <span style={{ color, fontSize: 10, letterSpacing: 1 }}>{op.operation}</span>
      <span style={{ color: "#555", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
        title={op.path || op.src_path}>
        {shortPath(op.path || op.src_path)}
        {op.dest_path && <span style={{ color: "#333" }}> → {shortPath(op.dest_path)}</span>}
      </span>
    </div>
  );
}

// ── Main App ─────────────────────────────────────────────────────────────────

export default function App() {
  const [stats, setStats] = useState(null);
  const [devices, setDevices] = useState([]);
  const [history, setHistory] = useState([]);
  const [events, setEvents] = useState([]);
  const [newIds, setNewIds] = useState(new Set());
  const [connected, setConnected] = useState(false);
  const [tab, setTab] = useState("live");  // live | history | logs
  const [logs, setLogs] = useState([]);
  const eventsRef = useRef(events);
  eventsRef.current = events;
  const esRef = useRef(null);

  // ── Fetch initial data ──────────────────────────────────────────────────
  const fetchAll = useCallback(async () => {
    try {
      const [s, d, h, r] = await Promise.all([
        fetch(`${API}/api/stats`).then(r => r.json()),
        fetch(`${API}/api/devices`).then(r => r.json()),
        fetch(`${API}/api/devices/history`).then(r => r.json()),
        fetch(`${API}/api/events/recent?limit=200`).then(r => r.json()),
      ]);
      setStats(s);
      setDevices(d);
      setHistory(h);
      setEvents(r);
    } catch (e) {
      console.warn("fetch error", e);
    }
  }, []);

  useEffect(() => { fetchAll(); }, [fetchAll]);

  // ── SSE stream ──────────────────────────────────────────────────────────
  useEffect(() => {
    const connect = () => {
      const es = new EventSource(`${API}/api/stream`);
      esRef.current = es;

      es.onopen = () => setConnected(true);
      es.onerror = () => {
        setConnected(false);
        es.close();
        setTimeout(connect, 3000);
      };

      es.onmessage = (e) => {
        const msg = JSON.parse(e.data);
        if (msg.type === "connected") { setConnected(true); return; }

        if (msg.type === "file_op") {
          const op = msg.data;
          const id = op.timestamp + op.operation + (op.path || "");
          setEvents(prev => [op, ...prev].slice(0, 300));
          setNewIds(prev => new Set([...prev, id]));
          setTimeout(() => setNewIds(prev => { const n = new Set(prev); n.delete(id); return n; }), 2000);
          setStats(prev => prev ? { ...prev, [op.operation]: (prev[op.operation] || 0) + 1 } : prev);
        }

        if (msg.type === "device_inserted") {
          setDevices(prev => [...prev.filter(d => d.mount_point !== msg.data.mount_point), msg.data]);
          setHistory(prev => [msg.data, ...prev]);
          setStats(prev => prev ? { ...prev, devices_inserted: (prev.devices_inserted || 0) + 1, currently_connected: (prev.currently_connected || 0) + 1 } : prev);
        }

        if (msg.type === "device_removed") {
          setDevices(prev => prev.filter(d => d.mount_point !== msg.data.mount_point));
          setHistory(prev => prev.map(d => d.mount_point === msg.data.mount_point ? msg.data : d));
          setStats(prev => prev ? { ...prev, devices_removed: (prev.devices_removed || 0) + 1, currently_connected: Math.max(0, (prev.currently_connected || 1) - 1) } : prev);
        }
      };
    };

    connect();
    return () => esRef.current?.close();
  }, []);

  // ── Logs tab ────────────────────────────────────────────────────────────
  useEffect(() => {
    if (tab === "logs") {
      fetch(`${API}/api/logs`).then(r => r.json()).then(setLogs).catch(() => {});
    }
  }, [tab]);

  // ── Render ──────────────────────────────────────────────────────────────
  return (
    <div style={{
      minHeight: "100vh",
      background: "#080808",
      color: "#ccc",
      fontFamily: "'IBM Plex Mono', 'Courier New', monospace",
    }}>
      {/* Google Fonts */}
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Courier+Prime:wght@400;700&family=IBM+Plex+Mono:wght@400;700&display=swap');
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; } ::-webkit-scrollbar-track { background: #111; } ::-webkit-scrollbar-thumb { background: #333; }
        body { background: #080808; }
      `}</style>

      {/* Header */}
      <div style={{
        borderBottom: "1px solid #1a1a1a",
        padding: "16px 32px",
        display: "flex",
        justifyContent: "space-between",
        alignItems: "center",
        position: "sticky", top: 0, background: "#080808", zIndex: 100,
      }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12 }}>
          <span style={{ fontSize: 11, color: "#333", letterSpacing: 4 }}>◈</span>
          <span style={{ fontSize: 16, color: "#fff", letterSpacing: 3, fontWeight: 700 }}>USB FORENSIC</span>
          <span style={{ fontSize: 11, color: "#333", letterSpacing: 2 }}>MONITOR</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 20, fontSize: 11 }}>
          <span style={{ color: connected ? "#39ff14" : "#ff3b3b", letterSpacing: 2 }}>
            {connected ? "● STREAM LIVE" : "○ RECONNECTING"}
          </span>
          <span style={{ color: "#333" }}>{new Date().toLocaleTimeString("en-GB")}</span>
        </div>
      </div>

      <div style={{ padding: "24px 32px" }}>

        {/* Stats row */}
        {stats && (
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 28 }}>
            <StatBox label="Connected"      value={stats.currently_connected} accent="#39ff14" />
            <StatBox label="Total Inserted" value={stats.devices_inserted}    accent="#00d4ff" />
            <StatBox label="Total Removed"  value={stats.devices_removed}     accent="#555" />
            <div style={{ width: 1, background: "#1a1a1a", margin: "0 4px" }} />
            <StatBox label="Created"  value={stats.FILE_CREATED}  accent="#39ff14" />
            <StatBox label="Modified" value={stats.FILE_MODIFIED} accent="#ffb800" />
            <StatBox label="Deleted"  value={stats.FILE_DELETED}  accent="#ff3b3b" />
            <StatBox label="Moved"    value={stats.FILE_MOVED}    accent="#00d4ff" />
          </div>
        )}

        {/* Active devices strip */}
        {devices.length > 0 && (
          <div style={{ marginBottom: 24 }}>
            <div style={{ fontSize: 10, letterSpacing: 3, color: "#39ff14", marginBottom: 10 }}>
              ● ACTIVE DEVICES ({devices.length})
            </div>
            {devices.map(d => <DeviceCard key={d.mount_point} device={d} />)}
          </div>
        )}

        {/* Tabs */}
        <div style={{ display: "flex", gap: 0, borderBottom: "1px solid #1a1a1a", marginBottom: 20 }}>
          {["live", "history", "logs"].map(t => (
            <button key={t} onClick={() => setTab(t)} style={{
              background: "none", border: "none",
              borderBottom: tab === t ? "2px solid #fff" : "2px solid transparent",
              color: tab === t ? "#fff" : "#444",
              padding: "8px 20px", fontSize: 11, letterSpacing: 2,
              textTransform: "uppercase", cursor: "pointer", transition: "all 0.2s",
            }}>
              {t}
            </button>
          ))}
        </div>

        {/* Live events */}
        {tab === "live" && (
          <div>
            <div style={{ fontSize: 10, color: "#333", letterSpacing: 2, marginBottom: 8 }}>
              REAL-TIME FILE OPERATIONS — {events.length} EVENTS
            </div>
            <div style={{ border: "1px solid #1a1a1a", maxHeight: "calc(100vh - 380px)", overflowY: "auto" }}>
              {/* Table header */}
              <div style={{
                display: "grid", gridTemplateColumns: "70px 24px 130px 1fr",
                gap: 10, padding: "6px 10px", borderBottom: "1px solid #1a1a1a",
                fontSize: 9, color: "#333", letterSpacing: 2, background: "#0d0d0d",
              }}>
                <span>TIME</span><span></span><span>OPERATION</span><span>PATH</span>
              </div>
              {events.length === 0 ? (
                <div style={{ padding: 40, textAlign: "center", color: "#222", fontSize: 13, letterSpacing: 2 }}>
                  AWAITING EVENTS…
                </div>
              ) : events.map((op, i) => {
                const id = op.timestamp + op.operation + (op.path || "");
                return <EventRow key={id + i} op={op} isNew={newIds.has(id)} />;
              })}
            </div>
          </div>
        )}

        {/* Device history */}
        {tab === "history" && (
          <div>
            <div style={{ fontSize: 10, color: "#333", letterSpacing: 2, marginBottom: 8 }}>
              DEVICE HISTORY — {history.length} DEVICES
            </div>
            {history.length === 0 ? (
              <div style={{ padding: 40, textAlign: "center", color: "#222", fontSize: 13, letterSpacing: 2 }}>
                NO DEVICES SEEN YET
              </div>
            ) : history.map((d, i) => <DeviceCard key={d.mount_point + i} device={d} />)}
          </div>
        )}

        {/* Log files */}
        {tab === "logs" && (
          <div>
            <div style={{ fontSize: 10, color: "#333", letterSpacing: 2, marginBottom: 8 }}>
              SAVED LOG FILES
            </div>
            {logs.length === 0 ? (
              <div style={{ padding: 40, textAlign: "center", color: "#222", fontSize: 13, letterSpacing: 2 }}>
                NO LOGS YET
              </div>
            ) : logs.map(name => (
              <a key={name} href={`${API}/api/logs/${name}`} target="_blank" rel="noreferrer"
                style={{
                  display: "block", padding: "10px 14px", borderBottom: "1px solid #111",
                  color: "#00d4ff", fontSize: 12, fontFamily: "'Courier Prime', monospace",
                  textDecoration: "none",
                }}>
                ↓ {name}
              </a>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
