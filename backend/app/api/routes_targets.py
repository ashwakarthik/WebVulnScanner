import hmac
import ipaddress
from fastapi import APIRouter, Depends, HTTPException, Request
from app.api.schemas import TargetRegistrationRequest, TargetRegistrationResponse
from app.core.config import settings
from app.core.security import TargetPolicy
from app.db.database import SessionLocal
from app.services.target_registration import TargetRegistrationService

router = APIRouter(tags=["targets"])

def get_service() -> TargetRegistrationService:
    return TargetRegistrationService(SessionLocal, TargetPolicy(settings))

def _guard(request: Request) -> None:
    client = request.client.host if request.client else ""
    try:
        loopback = ipaddress.ip_address(client).is_loopback
    except ValueError:
        loopback = False
    token = request.headers.get("x-local-registration-token", "")
    if not (settings.local_registration_enabled and settings.local_registration_token and loopback):
        raise HTTPException(status_code=403, detail="Local registration is unavailable.")
    if request.headers.get("host") not in settings.local_api_hosts or request.headers.get("origin") not in settings.local_frontend_origins:
        raise HTTPException(status_code=403, detail="Local registration origin is not permitted.")
    if not hmac.compare_digest(token, settings.local_registration_token):
        raise HTTPException(status_code=403, detail="Local registration request is not authorized.")

@router.post("/targets/register", response_model=TargetRegistrationResponse)
def register_target(request: Request, payload: TargetRegistrationRequest, service: TargetRegistrationService = Depends(get_service)) -> TargetRegistrationResponse:
    _guard(request)
    registration = service.register(payload.target_url, payload.authorization_confirmed)
    return TargetRegistrationResponse(id=registration.id, canonical_origin=registration.canonical_origin, acknowledgement_status=registration.acknowledgement_status, acknowledged_at=registration.acknowledged_at)
