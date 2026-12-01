"""Build a throwaway agentgateway v1.7.0 SQLite log from fixture rows."""
import json
import sqlite3
from pathlib import Path

HERE = Path(__file__).parent / "fixtures" / "agentgateway"
FIXTURE_ROWS = [json.loads(line) for line in (HERE / "request_logs.jsonl").read_text(encoding="utf-8").splitlines()]


def make_db(path: Path, rows: list[dict] = FIXTURE_ROWS, payloads: dict[str, str] | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.executescript((HERE / "schema.sql").read_text(encoding="utf-8"))
        for row in rows:
            cols = ", ".join(row)
            conn.execute(f"INSERT INTO request_logs ({cols}) VALUES ({', '.join('?' * len(row))})",  # noqa: S608
                         list(row.values()))
        for log_id, text in (payloads or {}).items():
            conn.execute("INSERT INTO request_log_payloads VALUES (?, ?, ?)", (log_id, text, text))
        conn.commit()
    finally:
        conn.close()
    return path
