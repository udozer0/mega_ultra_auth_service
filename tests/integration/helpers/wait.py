import time

import requests


def wait_for_health(base_url: str, timeout_seconds: int = 60) -> None:
    deadline = time.time() + timeout_seconds
    last_err = None

    while time.time() < deadline:
        try:
            r = requests.get(f"{base_url}/health", timeout=2)
            if r.status_code == 200:
                return
        except Exception as ex:
            last_err = ex

        time.sleep(0.5)

    raise RuntimeError(f"Service did not become healthy within {timeout_seconds}s. Last error: {last_err}")
