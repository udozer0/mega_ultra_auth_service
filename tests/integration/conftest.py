import os

import pytest

from tests.integration.helpers.db import Db
from tests.integration.helpers.wait import wait_for_health


@pytest.fixture(scope="session")
def base_url() -> str:
    return os.getenv("IT9_BASE_URL", "http://localhost:8081")


@pytest.fixture(scope="session")
def db() -> Db:
    return Db.from_env()


@pytest.fixture(scope="session", autouse=True)
def _wait_for_service(base_url: str) -> None:
    wait_for_health(base_url)
