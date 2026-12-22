"""SQLite content-hash cache and drift corrector for incremental scans."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path

from .models import Finding


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


class ScanCache:
    """Persistent SQLite cache mapping (file_path, content_sha256, rules_hash) -> findings."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS file_cache (
        file_path TEXT PRIMARY KEY,
        content_sha256 TEXT NOT NULL,
        rules_hash TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        updated_at REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scan_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_file_cache_hash ON file_cache(content_sha256);
    """

    def __init__(self, db_path: Path, enabled: bool = True) -> None:
        self.db_path = db_path
        self.enabled = enabled
        self.corrupted_recovered = False
        self._conn: sqlite3.Connection | None = None
        if self.enabled:
            self._open()

    def _open(self) -> None:
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(self.SCHEMA)
            self._conn.commit()
        except sqlite3.DatabaseError:
            self._recover_corrupted_db()
        except OSError:
            self.enabled = False
            self._conn = None

    def _recover_corrupted_db(self) -> None:
        self.close()
        self.corrupted_recovered = True
        try:
            if self.db_path.exists():
                self.db_path.unlink()
            for suffix in ("-wal", "-shm"):
                side = Path(f"{self.db_path}{suffix}")
                if side.exists():
                    side.unlink()
            self._conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            self._conn.executescript(self.SCHEMA)
            self._conn.commit()
        except (sqlite3.DatabaseError, OSError):
            self.enabled = False
            self._conn = None

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None

    def __enter__(self) -> "ScanCache":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get(self, file_path: str, content_sha256: str, rules_hash: str) -> list[Finding] | None:
        if not self.enabled or self._conn is None:
            return None
        try:
            row = self._conn.execute(
                "SELECT findings_json FROM file_cache "
                "WHERE file_path = ? AND content_sha256 = ? AND rules_hash = ?",
                (file_path, content_sha256, rules_hash),
            ).fetchone()
            if row is None:
                return None
            raw_list = json.loads(row[0])
            return [Finding.from_dict(item) for item in raw_list]
        except (sqlite3.DatabaseError, json.JSONDecodeError):
            self._recover_corrupted_db()
            return None

    def put(
        self,
        file_path: str,
        content_sha256: str,
        rules_hash: str,
        findings: list[Finding],
    ) -> None:
        if not self.enabled or self._conn is None:
            return
        payload = json.dumps([f.to_dict() for f in findings], ensure_ascii=False)
        try:
            self._conn.execute(
                "INSERT OR REPLACE INTO file_cache "
                "(file_path, content_sha256, rules_hash, findings_json, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (file_path, content_sha256, rules_hash, payload, time.time()),
            )
            self._conn.commit()
        except sqlite3.DatabaseError:
            self._recover_corrupted_db()

    def delete(self, file_path: str) -> None:
        if not self.enabled or self._conn is None:
            return
        try:
            self._conn.execute("DELETE FROM file_cache WHERE file_path = ?", (file_path,))
            self._conn.commit()
        except sqlite3.DatabaseError:
            self._recover_corrupted_db()

    def rename(
        self,
        old_path: str,
        new_path: str,
        content_sha256: str,
        rules_hash: str,
    ) -> list[Finding] | None:
        """Carry over cached findings on rename if content hash & rules hash still match."""
        if not self.enabled or self._conn is None:
            return None
        cached = self.get(old_path, content_sha256, rules_hash)
        self.delete(old_path)
        if cached is None:
            return None
        rebound = [
            Finding(
                checker=f.checker,
                rule_id=f.rule_id,
                severity=f.severity,
                file_path=new_path,
                line_number=f.line_number,
                message=f.message,
                snippet=f.snippet,
                column=f.column,
                metadata=dict(f.metadata),
            )
            for f in cached
        ]
        self.put(new_path, content_sha256, rules_hash, rebound)
        return rebound

    def get_meta(self, key: str) -> str | None:
        if not self.enabled or self._conn is None:
            return None
        try:
            row = self._conn.execute(
                "SELECT value FROM scan_meta WHERE key = ?",
                (key,),
            ).fetchone()
            return row[0] if row else None
        except sqlite3.DatabaseError:
            self._recover_corrupted_db()
            return None

    def set_meta(self, key: str, value: str) -> None:
        if not self.enabled or self._conn is None:
            return
        try:
            self._conn.execute(
                "INSERT OR REPLACE INTO scan_meta (key, value) VALUES (?, ?)",
                (key, value),
            )
            self._conn.commit()
        except sqlite3.DatabaseError:
            self._recover_corrupted_db()

    def record_full_scan(self, head_commit: str | None) -> None:
        self.set_meta("last_full_scan_ts", str(time.time()))
        if head_commit:
            self.set_meta("last_full_scan_commit", head_commit)

    def needs_drift_full_scan(
        self,
        commits_since_last: int | None,
        max_commits: int,
        max_hours: float,
        now: float | None = None,
    ) -> tuple[bool, str | None]:
        """Return (should_promote, reason) based on commit count or elapsed hours."""
        if not self.enabled:
            return False, None
        ts_raw = self.get_meta("last_full_scan_ts")
        if ts_raw is None:
            return False, None
        current = now if now is not None else time.time()
        try:
            elapsed_hours = (current - float(ts_raw)) / 3600.0
        except ValueError:
            return True, "invalid last_full_scan_ts metadata"
        if max_hours > 0 and elapsed_hours >= max_hours:
            return True, f"drift corrector: {elapsed_hours:.1f}h >= {max_hours}h since last full scan"
        if max_commits > 0 and commits_since_last is not None and commits_since_last >= max_commits:
            return (
                True,
                f"drift corrector: {commits_since_last} commits >= {max_commits} since last full scan",
            )
        return False, None
