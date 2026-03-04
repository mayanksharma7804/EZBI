"""
Health Check Routes
"""

from fastapi import APIRouter
from app.services.docker_service import DockerService

router = APIRouter()
docker_service = DockerService()


@router.get("/health")
async def health_check():
    """Health check endpoint"""
    docker_ready = docker_service.is_available()
    
    return {
        "status": "healthy" if docker_ready else "degraded",
        "docker": "ready" if docker_ready else "unavailable",
        "service": "EZBI Backend v0.1.0"
    }


@router.get("/status")
async def status():
    """Extended status endpoint"""
    return {
        "service": "EZBI Backend",
        "version": "0.1.0",
        "docker_ready": docker_service.is_available(),
        "containers_running": len(docker_service.get_all_containers()),
    }
