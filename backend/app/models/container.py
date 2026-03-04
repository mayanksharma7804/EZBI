"""
Container Models
"""

from pydantic import BaseModel
from typing import Optional
from datetime import datetime
from enum import Enum


class ContainerStatus(str, Enum):
    CREATING = "creating"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


class ContainerCreate(BaseModel):
    """Request model for container creation"""
    url: str
    domain: str
    timeout: int = 3600
    resolution: Optional[str] = "1920x1080"


class ContainerResponse(BaseModel):
    """Response model for container"""
    container_id: str
    status: ContainerStatus
    url: str
    domain: str
    stream_url: str
    created_at: datetime
    expires_at: datetime
    vnc_port: int
    websocket_port: int


class ContainerStatusResponse(BaseModel):
    """Response for container status"""
    container_id: str
    status: ContainerStatus
    uptime: int
    memory_usage: Optional[str] = None
    cpu_usage: Optional[str] = None
