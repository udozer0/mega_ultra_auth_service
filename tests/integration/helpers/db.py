from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

import psycopg


@dataclass
class DbConfig:
    host: str
    port: int
    dbname: str
    user: str
    password: str


class Db:
    def __init__(self, cfg: DbConfig):
        self._cfg = cfg

    @staticmethod
    def from_env() -> "Db":
        return Db(
            DbConfig(
                host=os.getenv("IT9_DB_HOST", "localhost"),
                port=int(os.getenv("IT9_DB_PORT", "54329")),
                dbname=os.getenv("IT9_DB_NAME", "auth"),
                user=os.getenv("IT9_DB_USER", "auth"),
                password=os.getenv("IT9_DB_PASSWORD", "auth"),
            )
        )

    def _conn(self):
        return psycopg.connect(
            host=self._cfg.host,
            port=self._cfg.port,
            dbname=self._cfg.dbname,
            user=self._cfg.user,
            password=self._cfg.password,
            autocommit=True,
        )

    def fetch_one(self, sql: str, params: Optional[Sequence[Any]] = None) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            with conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
                cur.execute(sql, params or [])
                row = cur.fetchone()
                return row

    def fetch_all(self, sql: str, params: Optional[Sequence[Any]] = None) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            with conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
                cur.execute(sql, params or [])
                return list(cur.fetchall())
