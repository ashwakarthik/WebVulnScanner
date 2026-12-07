import ipaddress
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from app.api import routes_targets
from app.core.config import Settings
from app.core.security import TargetPolicy
from app.db.database import Base
from app.db.models import TargetRegistration, TargetRegistrationAudit
from app.services.target_registration import TargetRegistrationService


def service(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'registration.db'}")
    event.listen(engine, "connect", lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    policy = TargetPolicy(Settings(), resolver=lambda _host, _port: {ipaddress.ip_address("8.8.8.8")})
    return TargetRegistrationService(sessions, policy), sessions, engine


def test_valid_registration_stores_origin_and_self_attestation(tmp_path) -> None:
    registration_service, sessions, _ = service(tmp_path)
    registration = registration_service.register("https://Example.test/path?secret=no-store", True)
    with sessions() as session:
        assert registration.canonical_origin == "https://example.test"
        assert session.query(TargetRegistrationAudit).one().registration_id == registration.id


def test_missing_acknowledgement_creates_no_registration(tmp_path) -> None:
    registration_service, sessions, _ = service(tmp_path)
    with pytest.raises(HTTPException):
        registration_service.register("https://example.test/?token=secret", False)
    with sessions() as session:
        assert session.query(TargetRegistration).count() == 0
        audit = session.query(TargetRegistrationAudit).one()
        assert audit.reason_code == "authorization_not_acknowledged"
        assert "secret" not in str(audit.__dict__)


def test_prohibited_target_audit_does_not_store_submitted_url(tmp_path) -> None:
    registration_service, sessions, _ = service(tmp_path)
    registration_service._target_policy = TargetPolicy(Settings(), resolver=lambda _host, _port: {ipaddress.ip_address("127.0.0.1")})
    with pytest.raises(HTTPException):
        registration_service.register("http://private.test/?token=secret", True)
    with sessions() as session:
        audit = session.query(TargetRegistrationAudit).one()
        assert audit.reason_code == "prohibited_target"
        assert "private.test" not in str(audit.__dict__)


def test_invalid_target_creates_minimized_rejected_audit(tmp_path) -> None:
    registration_service, sessions, _ = service(tmp_path)
    with pytest.raises(HTTPException):
        registration_service.register("ftp://user:pass@example.test/?token=secret", True)
    with sessions() as session:
        assert session.query(TargetRegistration).count() == 0
        audit = session.query(TargetRegistrationAudit).one()
        assert audit.reason_code == "invalid_target"
        assert "secret" not in str(audit.__dict__)


def test_sqlite_foreign_keys_are_enforced(tmp_path) -> None:
    _, _, engine = service(tmp_path)
    with engine.begin() as connection:
        with pytest.raises(Exception):
            connection.execute(text("INSERT INTO target_registration_audit (registration_id, event_type, outcome, created_at) VALUES (999, 'x', 'rejected', CURRENT_TIMESTAMP)"))


def test_local_guard_rejects_spoofed_forwarding_and_accepts_exact_local_request(monkeypatch) -> None:
    configured = Settings(local_registration_enabled=True, local_registration_token="test-token")
    monkeypatch.setattr(routes_targets, "settings", configured)
    valid = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), headers={"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:5173", "x-local-registration-token": "test-token"})
    routes_targets._guard(valid)
    spoofed = SimpleNamespace(client=SimpleNamespace(host="192.0.2.1"), headers={"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:5173", "x-local-registration-token": "test-token", "x-forwarded-for": "127.0.0.1"})
    with pytest.raises(HTTPException):
        routes_targets._guard(spoofed)
