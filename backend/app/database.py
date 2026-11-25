"""Metadata repository backed by SQLite or optional PostgreSQL."""
import os
import sqlite3
from datetime import datetime, timezone
from typing import Dict, List, Optional


class MetadataDatabase:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.is_postgres = db_path.startswith(("postgres://", "postgresql://"))
        if not self.is_postgres:
            os.makedirs(os.path.dirname(db_path) or ".", mode=0o700, exist_ok=True)
            if db_path != ":memory:":
                try:
                    descriptor = os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                    os.close(descriptor)
                except FileExistsError:
                    os.chmod(db_path, 0o600)
        self._init_schema()

    def _connect(self):
        if self.is_postgres:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("PostgreSQL memerlukan paket psycopg[binary].") from exc
            return psycopg.connect(self.db_path, row_factory=dict_row)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _sql(self, query: str) -> str:
        return query.replace("?", "%s") if self.is_postgres else query

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS documents_metadata (
                    doc_id TEXT PRIMARY KEY, original_filename TEXT NOT NULL,
                    mime_type TEXT NOT NULL, file_size BIGINT NOT NULL,
                    ciphertext_size BIGINT NOT NULL, ciphertext_path TEXT NOT NULL,
                    nonce_hex TEXT NOT NULL, auth_tag_hex TEXT NOT NULL,
                    sha256_original TEXT NOT NULL, threshold_k INTEGER NOT NULL DEFAULT 3,
                    total_n INTEGER NOT NULL DEFAULT 5, created_at TEXT NOT NULL
                )
            """)
        if not self.is_postgres and self.db_path != ":memory:":
            os.chmod(self.db_path, 0o600)

    def insert_document(self, record: Dict) -> None:
        with self._connect() as conn:
            conn.execute(self._sql("""
                INSERT INTO documents_metadata (
                    doc_id, original_filename, mime_type, file_size, ciphertext_size,
                    ciphertext_path, nonce_hex, auth_tag_hex, sha256_original,
                    threshold_k, total_n, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """), (
                record["doc_id"], record["original_filename"], record["mime_type"],
                record["file_size"], record["ciphertext_size"], record["ciphertext_path"],
                record["nonce_hex"], record["auth_tag_hex"], record["sha256_original"],
                record.get("threshold_k", 3), record.get("total_n", 5),
                record.get("created_at", datetime.now(timezone.utc).isoformat()),
            ))

    def get_document(self, doc_id: str) -> Optional[Dict]:
        with self._connect() as conn:
            row = conn.execute(self._sql("SELECT * FROM documents_metadata WHERE doc_id = ?"), (doc_id,)).fetchone()
            return dict(row) if row else None

    def list_documents(self) -> List[Dict]:
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT doc_id, original_filename, mime_type, file_size, ciphertext_size,
                       nonce_hex, auth_tag_hex, sha256_original, threshold_k, total_n, created_at
                FROM documents_metadata ORDER BY created_at DESC
            """).fetchall()
            return [dict(row) for row in rows]
