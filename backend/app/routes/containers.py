"""
Container Management Routes
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from app.models.container import ContainerCreate, ContainerResponse
from app.services.orchestrator import OrchestratorService
import logging

logger = logging.getLogger(__name__)
router = APIRouter()
orchestrator = OrchestratorService()


@router.post("/containers/create", response_model=dict)
async def create_container(request: ContainerCreate):
    """Create a new sandbox container"""
    try:
        result = await orchestrator.create_sandbox(request)
        return result
    except Exception as e:
        logger.error(f"Container creation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/containers/{container_id}")
async def get_container(container_id: str):
    """Get container information"""
    container = orchestrator.get_container_info(container_id)
    
    if not container:
        raise HTTPException(status_code=404, detail="Container not found")
    
    return container


@router.delete("/containers/{container_id}")
async def delete_container(container_id: str, background_tasks: BackgroundTasks):
    """Close and remove a container"""
    try:
        success = await orchestrator.close_sandbox(container_id)
        
        if not success:
            raise HTTPException(status_code=400, detail="Failed to close container")
        
        return {
            "status": "success",
            "container_id": container_id,
            "message": "Container closed"
        }
    except Exception as e:
        logger.error(f"Container deletion failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/containers")
async def list_containers():
    """List all active containers"""
    containers = orchestrator.get_active_containers()
    
    return {
        "count": len(containers),
        "containers": containers
    }


@router.post("/containers/cleanup")
async def cleanup_containers(background_tasks: BackgroundTasks):
    """Clean up expired containers"""
    count = await orchestrator.cleanup_expired()
    
    return {
        "status": "success",
        "cleaned": count,
        "message": f"Cleaned up {count} expired containers"
    }
