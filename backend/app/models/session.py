"""
Session Models
"""

from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class SessionCreate(BaseModel):
    """Request model for session creation"""
    user_id: str
    container_id: str
    ip_address: str
    user_agent: str


class SessionResponse(BaseModel):
    """Response model for session"""
    session_id: str
    user_id: str
    container_id: str
    ip_address: str
    user_agent: str
    created_at: datetime
    last_activity: datetime
    status: str


class SessionLog(BaseModel):
    """Log entry for session activity"""
    session_id: str
    timestamp: datetime
    action: str
    details: Optional[dict] = None
