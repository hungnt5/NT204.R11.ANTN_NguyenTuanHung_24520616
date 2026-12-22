import json
import os
import sqlite3

from alert_manager import to_epoch

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    seq       INTEGER PRIMARY KEY,
    alert_id  TEXT UNIQUE NOT NULL,
    sid       INTEGER NOT NULL,
    severity  TEXT NOT NULL,
    src_ip    TEXT,
    dst_ip    TEXT,
    protocol  TEXT,
    first_ts  REAL NOT NULL,
    last_ts   REAL NOT NULL,
    data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(first_ts, last_ts);
CREATE INDEX IF NOT EXISTS idx_alerts_sid ON alerts(sid);
"""

FILTER_COLUMNS = ("severity", "sid", "src_ip", "dst_ip", "protocol")


class AlertRepository:
    # Muc 2.3: luu alert ben vung bang SQLite. Cot rieng de truy van,
    # cot data giu nguyen Alert Object (JSON) de Report khong mat truong nao.

    def __init__(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)

    def close(self):
        self.conn.close()

    def save(self, alert):
        # Them moi hoac cap nhat (khi alert duoc aggregate them)
        row = (int(alert["alert_id"][1:]), alert["alert_id"], alert["sid"], alert["severity"],
               alert["src_ip"], alert["dst_ip"], alert["protocol"],
               to_epoch(alert["first_seen"]), to_epoch(alert["last_seen"]),
               json.dumps(alert, ensure_ascii=False))
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO alerts (seq, alert_id, sid, severity, src_ip, dst_ip,"
                " protocol, first_ts, last_ts, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", row)

    def get(self, alert_id):
        row = self.conn.execute("SELECT data FROM alerts WHERE alert_id = ?",
                                (alert_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def next_seq(self):
        row = self.conn.execute("SELECT MAX(seq) FROM alerts").fetchone()
        return (row[0] or 0) + 1

    def count(self):
        return self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def query(self, start=None, end=None, **criteria):
        # Lay alert co khoang [first_seen, last_seen] giao voi [start, end].
        # criteria: severity, sid, src_ip, dst_ip, protocol (so sanh bang)
        unknown = set(criteria) - set(FILTER_COLUMNS)
        if unknown:
            raise ValueError(f"tieu chi truy van khong ho tro: {sorted(unknown)}")

        clauses, params = [], []
        if start is not None:
            clauses.append("last_ts >= ?")
            params.append(to_epoch(start))
        if end is not None:
            clauses.append("first_ts <= ?")
            params.append(to_epoch(end))
        for column in FILTER_COLUMNS:
            value = criteria.get(column)
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)

        sql = "SELECT data FROM alerts"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY first_ts, seq"
        return [json.loads(r[0]) for r in self.conn.execute(sql, params)]
