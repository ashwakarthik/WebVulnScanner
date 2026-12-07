"""Target registration with self-attestation and minimized audit records."""

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.security import TargetPolicy
from app.db.models import TargetRegistration, TargetRegistrationAudit


class TargetRegistrationService:
    def __init__(self, sessions: sessionmaker, target_policy: TargetPolicy) -> None:
        self._sessions = sessions
        self._target_policy = target_policy

    def register(self, target_url: str, authorization_confirmed: bool) -> TargetRegistration:
        session: Session = self._sessions()
        try:
            try:
                target = self._target_policy.validate(target_url)
            except HTTPException as exc:
                reason = "prohibited_target" if exc.status_code == 403 else "invalid_target"
                self._record_rejection(session, reason)
                raise

            if not authorization_confirmed:
                self._record_rejection(
                    session,
                    "authorization_not_acknowledged",
                    event_type="acknowledgement_recorded",
                )
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Explicit authorization self-attestation is required.",
                )

            existing = (
                session.query(TargetRegistration)
                .filter(TargetRegistration.canonical_origin == target.origin)
                .first()
            )
            if existing is not None:
                self._record_rejection(session, "duplicate_origin")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This origin is already registered.",
                )

            now = datetime.now(timezone.utc)
            registration = TargetRegistration(canonical_origin=target.origin, acknowledged_at=now)
            session.add(registration)
            try:
                session.flush()
            except IntegrityError:
                # The unique origin constraint also covers concurrent registrations.
                session.rollback()
                self._record_rejection(session, "duplicate_origin")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This origin is already registered.",
                ) from None

            session.add(
                TargetRegistrationAudit(
                    registration_id=registration.id,
                    event_type="registration_attempt",
                    outcome="accepted",
                    reason_code=None,
                )
            )
            session.commit()
            session.refresh(registration)
            return registration
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @staticmethod
    def _record_rejection(
        session: Session,
        reason_code: str,
        event_type: str = "registration_attempt",
    ) -> None:
        """Store only a controlled reason code, never the submitted URL or headers."""
        session.add(
            TargetRegistrationAudit(
                event_type=event_type,
                outcome="rejected",
                reason_code=reason_code,
            )
        )
        session.commit()
