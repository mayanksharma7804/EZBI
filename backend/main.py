"""
EZBI Backend - FastAPI Server
Ephemeral Zero-Trust Browser Isolation
"""

from fastapi import FastAPI, HTTPException, WebSocket, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import uvicorn
import logging
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Initialize FastAPI app
app = FastAPI(
    title="EZBI Backend",
    description="Ephemeral Zero-Trust Browser Isolation Backend",
    version="0.1.0"
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Import routes
from app.routes import containers, sessions, health

# Include routers
app.include_router(health.router, prefix="/api", tags=["health"])
app.include_router(containers.router, prefix="/api", tags=["containers"])
app.include_router(sessions.router, prefix="/api", tags=["sessions"])


@app.on_event("startup")
async def startup_event():
    """Initialize on startup"""
    logger.info("EZBI Backend starting...")
    logger.info(f"Docker Host: {os.getenv('DOCKER_HOST', 'unix:///var/run/docker.sock')}")
    logger.info(f"NoVNC Port Range: {os.getenv('NOVNC_PORT_START', '6080')}")


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    logger.info("EZBI Backend shutting down...")
    # TODO: Cleanup all active containers


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "EZBI Backend",
        "version": "0.1.0",
        "status": "running",
        "endpoints": {
            "health": "/api/health",
            "containers": "/api/containers",
            "sessions": "/api/sessions"
        }
    }


if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=port,
        reload=os.getenv("ENV", "development") == "development",
        log_level="info"
    )
