"""
Container Orchestrator Service
Manages container lifecycle and session management
"""

import logging
import uuid
from datetime import datetime, timedelta
from typing import Dict, Optional
from app.services.docker_service import DockerService
from app.models.container import ContainerCreate, ContainerResponse, ContainerStatus

logger = logging.getLogger(__name__)


class OrchestratorService:
    """Orchestrates container creation and management"""

    def __init__(self):
        """Initialize orchestrator"""
        self.docker = DockerService()
        self.active_containers: Dict[str, Dict] = {}

    async def create_sandbox(self, request: ContainerCreate) -> Dict:
        """
        Create a new sandbox container
        
        Args:
            request: ContainerCreate request
            
        Returns:
            Container response with stream URL
        """
        container_id = f"ezbi-{uuid.uuid4().hex[:8]}"
        
        try:
            # Create Docker container
            container_info = await self._create_docker_container(
                request.domain,
                request.url,
                request.timeout
            )

            # Store container info
            self.active_containers[container_id] = {
                'id': container_id,
                'docker_id': container_info['container_id'],
                'domain': request.domain,
                'url': request.url,
                'status': ContainerStatus.RUNNING,
                'created_at': datetime.now(),
                'expires_at': datetime.now() + timedelta(seconds=request.timeout),
                'vnc_port': container_info['vnc_port'],
                'novnc_port': container_info['novnc_port'],
            }

            # Build stream URL
            stream_url = f"http://localhost:{container_info['novnc_port']}/vnc.html?path=?token={container_id}"

            logger.info(f"Sandbox created: {container_id} for {request.domain}")

            return {
                'container_id': container_id,
                'status': ContainerStatus.RUNNING,
                'url': request.url,
                'domain': request.domain,
                'stream_url': stream_url,
                'created_at': datetime.now().isoformat(),
                'expires_at': self.active_containers[container_id]['expires_at'].isoformat(),
                'vnc_port': container_info['vnc_port'],
                'websocket_port': container_info['novnc_port'],
            }

        except Exception as e:
            logger.error(f"Failed to create sandbox: {e}")
            raise

    async def _create_docker_container(self, domain: str, url: str, timeout: int) -> Dict:
        """Create Docker container"""
        return await self.docker.create_container(domain, url, timeout)

    async def close_sandbox(self, container_id: str) -> bool:
        """
        Close and cleanup a sandbox
        
        Args:
            container_id: Container ID to close
            
        Returns:
            True if successful
        """
        try:
            if container_id not in self.active_containers:
                logger.warning(f"Container not found: {container_id}")
                return False

            container = self.active_containers[container_id]
            docker_id = container['docker_id']

            # Stop Docker container
            success = self.docker.stop_container(docker_id)

            # Remove from tracking
            if success:
                del self.active_containers[container_id]
                logger.info(f"Sandbox closed: {container_id}")

            return success

        except Exception as e:
            logger.error(f"Failed to close sandbox: {e}")
            return False

    def get_container_info(self, container_id: str) -> Optional[Dict]:
        """Get container information"""
        return self.active_containers.get(container_id)

    def get_active_containers(self) -> list:
        """Get all active containers"""
        return list(self.active_containers.values())

    async def cleanup_expired(self) -> int:
        """Clean up expired containers"""
        logger.info("Starting cleanup of expired containers...")
        
        expired = []
        now = datetime.now()

        for container_id, container in self.active_containers.items():
            if container['expires_at'] < now:
                expired.append(container_id)

        for container_id in expired:
            await self.close_sandbox(container_id)

        logger.info(f"Cleaned up {len(expired)} expired containers")
        return len(expired)
