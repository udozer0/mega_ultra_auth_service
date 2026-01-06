from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

import requests


def post_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Tuple[int, Any]:
    r = requests.post(url, json=payload, headers=headers, timeout=10)
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, r.text


def get(url: str, headers: Optional[Dict[str, str]] = None) -> Tuple[int, Any]:
    r = requests.get(url, headers=headers, timeout=10)
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, r.text
