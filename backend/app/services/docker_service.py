"""
Docker Service
Manages container lifecycle
"""

import docker
import os
import logging
from typing import Optional, Dict
from app.models.container import ContainerStatus

logger = logging.getLogger(__name__)


class DockerService:
    """Handles Docker operations"""

    def __init__(self):
        """Initialize Docker client"""
        docker_host = os.getenv("DOCKER_HOST", "unix:///var/run/docker.sock")
        try:
            self.client = docker.from_env()
            logger.info("Docker client initialized")
        except Exception as e:
            logger.error(f"Failed to connect to Docker: {e}")
            self.client = None

    def is_available(self) -> bool:
        """Check if Docker is available"""
        if not self.client:
            return False
        try:
            self.client.ping()
            return True
        except Exception as e:
            logger.error(f"Docker ping failed: {e}")
            return False

    async def create_container(self, domain: str, url: str, timeout: int = 3600) -> Dict:
        """
        Create a new container for the given domain
        
        Args:
            domain: Domain to browse
            url: URL to open
            timeout: Container lifetime in seconds
            
        Returns:
            Container info dict
        """
        try:
            if not self.is_available():
                raise RuntimeError("Docker is not available")

            container_name = f"ezbi-{domain}-{id(url)}"
            
            # Run container with NoVNC
            container = self.client.containers.run(
                "ezbi-sandbox:latest",
                name=container_name,
                detach=True,
                ports={
                    '5900/tcp': None,      # VNC port
                    '6080/tcp': None,      # NoVNC port
                },
                environment={
                    'CONTAINER_DOMAIN': domain,
                    'CONTAINER_URL': url,
                    'CONTAINER_TIMEOUT': str(timeout),
                },
                volumes={
                    '/dev/shm': {'bind': '/dev/shm', 'mode': 'rw'},
                },
                sysctls={
                    'net.ipv4.ip_forward': 1,
                },
                cap_add=['SYS_ADMIN'],
                security_opt=['seccomp=unconfined'],
            )

            # Get port mappings
            container.reload()
            port_info = container.ports
            
            vnc_port = port_info['5900/tcp'][0]['HostPort'] if port_info.get('5900/tcp') else 5900
            novnc_port = port_info['6080/tcp'][0]['HostPort'] if port_info.get('6080/tcp') else 6080

            result = {
                'container_id': container.id,
                'status': 'running',
                'vnc_port': int(vnc_port),
                'novnc_port': int(novnc_port),
                'domain': domain,
                'url': url,
            }

            logger.info(f"Container created: {container.id} on port {novnc_port}")
            return result

        except Exception as e:
            logger.error(f"Failed to create container: {e}")
            raise

    def stop_container(self, container_id: str) -> bool:
        """Stop and remove a container"""
        try:
            container = self.client.containers.get(container_id)
            container.stop(timeout=10)
            container.remove()
            logger.info(f"Container stopped: {container_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to stop container: {e}")
            return False

    def get_container_status(self, container_id: str) -> Optional[Dict]:
        """Get container status"""
        try:
            container = self.client.containers.get(container_id)
            container.reload()
            
            return {
                'container_id': container.id,
                'status': container.status,
                'created': container.attrs['Created'],
                'memory_usage': container.stats(stream=False).get('memory_stats'),
            }
        except Exception as e:
            logger.error(f"Failed to get container status: {e}")
            return None

    def get_all_containers(self) -> list:
        """Get all EZBI containers"""
        try:
            containers = self.client.containers.list(
                filters={'label': 'ezbi=true'}
            )
            return [{'id': c.id, 'status': c.status} for c in containers]
        except Exception as e:
            logger.error(f"Failed to list containers: {e}")
            return []

    def cleanup_expired_containers(self) -> int:
        """Remove expired containers"""
        import time
        try:
            containers = self.client.containers.list(all=True)
            removed = 0
            
            for container in containers:
                # Check if container is expired based on labels
                labels = container.labels or {}
                if 'ezbi' in labels and labels.get('ezbi') == 'true':
                    created_ts = int(container.attrs['Created'].split('.')[0])
                    current_ts = int(time.time())
                    timeout = int(labels.get('timeout', 3600))
                    
                    if current_ts - created_ts > timeout:
                        container.stop()
                        container.remove()
                        removed += 1
                        
            logger.info(f"Cleaned up {removed} expired containers")
            return removed
            
        except Exception as e:
            logger.error(f"Failed to cleanup containers: {e}")
            return 0
