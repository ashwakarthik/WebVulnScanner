"""Target registration with self-attestation and minimized audit records."""
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session, sessionmaker
from app.core.security import TargetPolicy
from app.db.models import TargetRegistration, TargetRegistrationAudit

class TargetRegistrationService:
    def __init__(self, sessions: sessionmaker, target_policy: TargetPolicy) -> None:
        self._sessions, self._target_policy = sessions, target_policy

    def register(self, target_url: str, authorization_confirmed: bool) -> TargetRegistration:
        session: Session = self._sessions()
        try:
            try:
                target = self._target_policy.validate(target_url)
            except HTTPException as exc:
                reason = "prohibited_target" if exc.status_code == 403 else "invalid_target"
                session.add(TargetRegistrationAudit(event_type="registration_attempt", outcome="rejected", reason_code=reason))
                session.commit()
                raise
            if not authorization_confirmed:
                session.add(TargetRegistrationAudit(event_type="acknowledgement_recorded", outcome="rejected", reason_code="authorization_not_acknowledged"))
                session.commit()
                raise HTTPException(status_code=400, detail="Explicit authorization self-attestation is required.")
            now = datetime.now(timezone.utc)
            registration = TargetRegistration(canonical_origin=target.origin, acknowledged_at=now)
            session.add(registration)
            session.flush()
            session.add(TargetRegistrationAudit(registration_id=registration.id, event_type="registration_attempt", outcome="accepted", reason_code=None))
            session.commit()
            session.refresh(registration)
            return registration
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
