import time
import uuid

from tests.integration.helpers.http import get, post_json
from tests.integration.helpers.tokens import get_latest_outbox_token


def _wait_outbox_token(db, msg_type: str, destination: str, timeout_seconds: int = 10) -> str:
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        token = get_latest_outbox_token(db, msg_type, destination=destination)
        if token:
            return token
        time.sleep(0.2)
    raise AssertionError(f"Outbox token not found: type={msg_type} destination={destination}")


def test_e2e_device_login_flow(base_url, db):
    email = f"it9_{uuid.uuid4().hex[:12]}@dl.local"
    password = "12345678"

    st, body = post_json(f"{base_url}/auth/register", {"email": email, "password": password})
    assert st == 201, body

    ver_token = _wait_outbox_token(db, "email_verification", destination=email)
    st, body = post_json(f"{base_url}/auth/email/verify", {"token": ver_token})
    assert st == 200, body

    st, body = post_json(
        f"{base_url}/auth/login",
        {"email": email, "password": password, "deviceId": "it9-dev-b"},
    )
    assert st == 200, body
    access_b = body.get("accessToken")
    assert access_b

    st, body = post_json(
        f"{base_url}/auth/device-login/start",
        {"deviceId": "it9-dev-a"},
    )
    assert st == 201, body
    request_id = body.get("requestId")
    code = body.get("code")
    assert request_id and code

    st, body = post_json(
        f"{base_url}/auth/device-login/approve",
        {"requestId": request_id, "code": code},
        headers={"Authorization": f"Bearer {access_b}"},
    )
    assert st == 200, body
    assert body.get("ok") is True

    st, body = get(
        f"{base_url}/auth/device-login/poll?requestId={request_id}&code={code}",
    )
    assert st == 200, body
    assert body.get("status") == "approved"
    access_a = body.get("accessToken")
    refresh_a = body.get("refreshToken")
    assert access_a and refresh_a

    st, body = get(
        f"{base_url}/auth/device-login/poll?requestId={request_id}&code={code}",
    )
    assert st == 400, body
    assert body.get("error") == "invalid_or_expired_request"

    st, body = get(
        f"{base_url}/auth/sessions",
        headers={"Authorization": f"Bearer {access_a}"},
    )
    assert st == 200, body
    assert body.get("ok") is True
