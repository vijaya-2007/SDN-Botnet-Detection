import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).resolve().parent / "data" / "detections.db"


def get_conn():
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS predictions (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT    NOT NULL,
            label     TEXT    NOT NULL,
            confidence REAL   NOT NULL,
            risk      TEXT    NOT NULL,
            anomaly   INTEGER NOT NULL,
            action    TEXT    NOT NULL,
            duration  REAL,
            protocol  TEXT,
            src_bytes REAL,
            dst_bytes REAL,
            packets   REAL,
            syn_count REAL,
            dst_port  INTEGER,
            unique_dst REAL,
            flow_rate REAL
        );

        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    UNIQUE NOT NULL,
            password TEXT    NOT NULL
        );
        """)
        # Insert default admin user if not exists (password: admin123)
        cur = conn.execute("SELECT id FROM users WHERE username='admin'")
        if cur.fetchone() is None:
            import hashlib
            pw = hashlib.sha256("admin123".encode()).hexdigest()
            conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("admin", pw))
        conn.commit()


def log_prediction(result: dict, row: dict = None):
    row = row or {}
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO predictions
              (timestamp, label, confidence, risk, anomaly, action,
               duration, protocol, src_bytes, dst_bytes, packets,
               syn_count, dst_port, unique_dst, flow_rate)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            result["timestamp"], result["label"], result["confidence"],
            result["risk"], int(result["anomaly"]), result["action"],
            row.get("duration"), row.get("protocol"), row.get("src_bytes"),
            row.get("dst_bytes"), row.get("packets"), row.get("syn_count"),
            row.get("dst_port"), row.get("unique_dst"), row.get("flow_rate"),
        ))
        conn.commit()


def recent_predictions(limit=8):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM predictions ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def all_predictions(limit=500):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM predictions ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def chart_data():
    """Returns label counts and hourly counts for charts."""
    with get_conn() as conn:
        label_rows = conn.execute(
            "SELECT label, COUNT(*) as cnt FROM predictions GROUP BY label"
        ).fetchall()
        hour_rows = conn.execute("""
            SELECT strftime('%H:00', timestamp) as hour, COUNT(*) as cnt
            FROM predictions
            GROUP BY hour
            ORDER BY hour
        """).fetchall()
    labels = {r["label"]: r["cnt"] for r in label_rows}
    hours  = {r["hour"]: r["cnt"] for r in hour_rows}
    return labels, hours


def verify_user(username, password):
    import hashlib
    pw = hashlib.sha256(password.encode()).hexdigest()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id FROM users WHERE username=? AND password=?", (username, pw)
        ).fetchone()
    return row is not None


def total_count():
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) as cnt FROM predictions").fetchone()
    return row["cnt"] if row else 0
