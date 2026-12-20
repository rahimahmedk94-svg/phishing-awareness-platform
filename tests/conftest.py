import re

import pytest

from app import create_app
from app.security import reset_rate_limits


@pytest.fixture()
def app(tmp_path):
    reset_rate_limits()
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "DATABASE": str(tmp_path / "test.db"),
        "RATE_LIMIT_PER_MINUTE": 10000,
    })
    yield application
    reset_rate_limits()


@pytest.fixture()
def client(app):
    return app.test_client()


def get_csrf(client) -> str:
    """Load a page and read the CSRF token from its <meta> tag, like the browser does."""
    html = client.get("/").get_data(as_text=True)
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match, "CSRF meta tag missing"
    return match.group(1)


class ApiClient:
    """Small wrapper that sends JSON with a valid CSRF token."""

    def __init__(self, client):
        self.client = client
        self.token = get_csrf(client)

    def post(self, path, body=None, **kwargs):
        headers = {"X-CSRF-Token": self.token}
        headers.update(kwargs.pop("headers", {}))
        return self.client.post(path, json=body if body is not None else {}, headers=headers, **kwargs)

    def get(self, path, **kwargs):
        return self.client.get(path, **kwargs)


@pytest.fixture()
def api(client):
    return ApiClient(client)
