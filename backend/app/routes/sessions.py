"""
Session Management Routes
"""

from fastapi import APIRouter, HTTPException
from app.models.session import SessionCreate, SessionResponse
import logging
import uuid
from datetime import datetime

logger = logging.getLogger(__name__)
router = APIRouter()

# In-memory session store (would be database in production)
sessions_store = {}


@router.post("/sessions", response_model=dict)
async def create_session(request: SessionCreate):
    """Create a new session"""
    try:
        session_id = f"sess-{uuid.uuid4().hex[:8]}"
        
        session = {
            "session_id": session_id,
            "user_id": request.user_id,
            "container_id": request.container_id,
            "ip_address": request.ip_address,
            "user_agent": request.user_agent,
            "created_at": datetime.now().isoformat(),
            "last_activity": datetime.now().isoformat(),
            "status": "active"
        }
        
        sessions_store[session_id] = session
        
        logger.info(f"Session created: {session_id}")
        return session
        
    except Exception as e:
        logger.error(f"Session creation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/sessions/{session_id}")
async def get_session(session_id: str):
    """Get session information"""
    if session_id not in sessions_store:
        raise HTTPException(status_code=404, detail="Session not found")
    
    return sessions_store[session_id]


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: str):
    """Close a session"""
    if session_id not in sessions_store:
        raise HTTPException(status_code=404, detail="Session not found")
    
    del sessions_store[session_id]
    
    logger.info(f"Session closed: {session_id}")
    return {
        "status": "success",
        "session_id": session_id,
        "message": "Session closed"
    }


@router.get("/sessions")
async def list_sessions():
    """List all active sessions"""
    return {
        "count": len(sessions_store),
        "sessions": list(sessions_store.values())
    }
