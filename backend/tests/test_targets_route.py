"""HTTP-level integration tests for the local target registration route."""

from __future__ import annotations

import asyncio
import ipaddress

import httpx
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.api import routes_targets
from app.core.config import Settings
from app.core.security import TargetPolicy
from app.db.database import Base
from app.db.models import TargetRegistration, TargetRegistrationAudit
from app.main import app
from app.services.target_registration import TargetRegistrationService


PUBLIC_IP = ipaddress.ip_address("8.8.8.8")
TOKEN = "integration-test-token"
TARGET_URL = "https://Example.test/path?token=secret"
CANONICAL_ORIGIN = "https://example.test"


class RouteClient:
    """Synchronous wrapper around the async ASGI transport.

    Starlette's ``TestClient`` cannot override the client address, so the
    route guard's loopback check needs ``httpx.ASGITransport`` directly.
    """

    def __init__(self, sessions: sessionmaker, configured: Settings) -> None:
        self.sessions = sessions
        self.settings = configured

    def request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
        client_host: str = "127.0.0.1",
    ) -> httpx.Response:
        async def send() -> httpx.Response:
            transport = httpx.ASGITransport(app=app, client=(client_host, 50000))
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8000"
            ) as client:
                return await client.request(method, path, json=json, headers=headers)

        return asyncio.run(send())

    def post(self, path: str, **kwargs) -> httpx.Response:
        return self.request("POST", path, **kwargs)

    def options(self, path: str, **kwargs) -> httpx.Response:
        return self.request("OPTIONS", path, **kwargs)


@pytest.fixture
def route(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'route.db'}")
    event.listen(
        engine,
        "connect",
        lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"),
    )
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)

    configured = Settings(
        local_registration_enabled=True,
        local_registration_token=TOKEN,
        local_api_hosts=("127.0.0.1:8000",),
        local_frontend_origins=("http://127.0.0.1:5173",),
    )
    monkeypatch.setattr(routes_targets, "settings", configured)

    policy = TargetPolicy(configured, resolver=lambda _host, _port: {PUBLIC_IP})

    def override_service() -> TargetRegistrationService:
        return TargetRegistrationService(sessions, policy)

    app.dependency_overrides[routes_targets.get_service] = override_service
    try:
        yield RouteClient(sessions, configured)
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def headers(**overrides: str) -> dict[str, str]:
    values = {
        "host": "127.0.0.1:8000",
        "origin": "http://127.0.0.1:5173",
        "x-local-registration-token": TOKEN,
    }
    values.update(overrides)
    return values


def registration_body(authorization_confirmed: bool = True) -> dict[str, object]:
    return {
        "target_url": TARGET_URL,
        "authorization_confirmed": authorization_confirmed,
    }


def test_route_accepts_acknowledged_public_target(route: RouteClient) -> None:
    response = route.post(
        "/api/targets/register", json=registration_body(), headers=headers()
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["canonical_origin"] == CANONICAL_ORIGIN
    assert payload["acknowledgement_status"] == "acknowledged"
    assert "secret" not in response.text
    assert TOKEN not in response.text
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 1
        audit = session.query(TargetRegistrationAudit).one()
        assert audit.outcome == "accepted"
        assert audit.reason_code is None


def test_route_rejects_missing_acknowledgement(route: RouteClient) -> None:
    response = route.post(
        "/api/targets/register",
        json=registration_body(authorization_confirmed=False),
        headers=headers(),
    )

    assert response.status_code == 400
    assert "authorization" in response.json()["detail"].lower()
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 0
        audit = session.query(TargetRegistrationAudit).one()
        assert audit.event_type == "acknowledgement_recorded"
        assert audit.reason_code == "authorization_not_acknowledged"
        assert "secret" not in str(audit.__dict__)


def test_route_returns_409_for_duplicate_canonical_origin(route: RouteClient) -> None:
    first = route.post(
        "/api/targets/register", json=registration_body(), headers=headers()
    )
    assert first.status_code == 200

    duplicate = route.post(
        "/api/targets/register",
        json={
            "target_url": "https://example.test/other?token=second-secret",
            "authorization_confirmed": True,
        },
        headers=headers(),
    )

    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "This origin is already registered."
    assert "second-secret" not in duplicate.text
    assert TOKEN not in duplicate.text
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 1
        reasons = {
            audit.reason_code
            for audit in session.query(TargetRegistrationAudit).all()
        }
        assert reasons == {None, "duplicate_origin"}


def test_route_rejects_invalid_token_before_service(route: RouteClient) -> None:
    response = route.post(
        "/api/targets/register",
        json=registration_body(),
        headers=headers(**{"x-local-registration-token": "wrong-token"}),
    )

    assert response.status_code == 403
    assert "wrong-token" not in response.text
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 0
        assert session.query(TargetRegistrationAudit).count() == 0


def test_route_rejects_when_registration_is_disabled(
    route: RouteClient, monkeypatch
) -> None:
    monkeypatch.setattr(
        routes_targets,
        "settings",
        Settings(local_registration_enabled=False, local_registration_token=TOKEN),
    )

    response = route.post(
        "/api/targets/register", json=registration_body(), headers=headers()
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Local registration is unavailable."
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 0


def test_route_rejects_non_loopback_client(route: RouteClient) -> None:
    response = route.post(
        "/api/targets/register",
        json=registration_body(),
        headers=headers(),
        client_host="192.0.2.1",
    )

    assert response.status_code == 403
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 0


@pytest.mark.parametrize(
    ("header_name", "header_value"),
    [
        ("host", "attacker.example"),
        ("origin", "http://attacker.example"),
    ],
)
def test_route_rejects_unexpected_host_and_origin(
    route: RouteClient, header_name: str, header_value: str
) -> None:
    response = route.post(
        "/api/targets/register",
        json=registration_body(),
        headers=headers(**{header_name: header_value}),
    )

    assert response.status_code == 403
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 0


def test_route_does_not_store_or_echo_prohibited_target(
    route: RouteClient,
) -> None:
    private_policy = TargetPolicy(
        route.settings,
        resolver=lambda _host, _port: {ipaddress.ip_address("127.0.0.1")},
    )
    app.dependency_overrides[routes_targets.get_service] = (
        lambda: TargetRegistrationService(route.sessions, private_policy)
    )

    response = route.post(
        "/api/targets/register",
        json={
            "target_url": "http://private.test/?token=private-secret",
            "authorization_confirmed": True,
        },
        headers=headers(),
    )

    assert response.status_code == 403
    assert "private.test" not in response.text
    assert "private-secret" not in response.text
    assert TOKEN not in response.text
    with route.sessions() as session:
        assert session.query(TargetRegistration).count() == 0
        audit = session.query(TargetRegistrationAudit).one()
        assert audit.reason_code == "prohibited_target"
        assert "private" not in str(audit.__dict__)


def test_cors_preflight_allows_registration_token_header(route: RouteClient) -> None:
    response = route.options(
        "/api/targets/register",
        headers={
            "origin": "http://127.0.0.1:5173",
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type,x-local-registration-token",
        },
    )

    assert response.status_code == 200
    assert (
        "x-local-registration-token"
        in response.headers["access-control-allow-headers"].lower()
    )
