"""
EZBI Configuration
"""

import os
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings"""
    
    # Server
    ENV: str = os.getenv("ENV", "development")
    PORT: int = int(os.getenv("PORT", 8000))
    HOST: str = os.getenv("HOST", "0.0.0.0")
    DEBUG: bool = ENV == "development"
    
    # Docker
    DOCKER_HOST: str = os.getenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    DOCKER_NETWORK: str = os.getenv("DOCKER_NETWORK", "ezbi-network")
    SANDBOX_IMAGE: str = os.getenv("SANDBOX_IMAGE", "ezbi-sandbox:latest")
    
    # NoVNC
    NOVNC_PORT_START: int = int(os.getenv("NOVNC_PORT_START", 6080))
    NOVNC_PORT_END: int = int(os.getenv("NOVNC_PORT_END", 7080))
    
    # Container defaults
    DEFAULT_TIMEOUT: int = int(os.getenv("DEFAULT_TIMEOUT", 3600))
    DEFAULT_RESOLUTION: str = os.getenv("DEFAULT_RESOLUTION", "1920x1080")
    
    # Database (optional)
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./ezbi.db")
    
    # Redis (optional)
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379")
    
    # Security
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")
    CORS_ORIGINS: list = ["*"]
    
    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
