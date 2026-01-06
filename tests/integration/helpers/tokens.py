from __future__ import annotations

from typing import Optional

from tests.integration.helpers.db import Db


def get_latest_outbox_token(db: Db, msg_type: str, destination: Optional[str] = None) -> Optional[str]:
    if destination:
        row = db.fetch_one(
            "SELECT payload->>'token' AS token "
            "FROM outbox_messages "
            "WHERE type = %s AND destination = %s "
            "ORDER BY created_at DESC LIMIT 1",
            [msg_type, destination],
        )
    else:
        row = db.fetch_one(
            "SELECT payload->>'token' AS token "
            "FROM outbox_messages "
            "WHERE type = %s "
            "ORDER BY created_at DESC LIMIT 1",
            [msg_type],
        )

    if not row:
        return None
    return row.get("token")
