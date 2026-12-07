from datetime import datetime
from pydantic import BaseModel, Field

class TargetRegistrationRequest(BaseModel):
    target_url: str = Field(max_length=2048)
    authorization_confirmed: bool = False

class TargetRegistrationResponse(BaseModel):
    id: int
    canonical_origin: str
    acknowledgement_status: str
    acknowledged_at: datetime
