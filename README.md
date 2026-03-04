# EZBI - Ephemeral Zero-Trust Browser Isolation

🛡️ A lightweight, open-source browser extension that automatically isolates untrusted links in disposable, virtualized sandboxes.

## Overview

### The Problem

Traditional browsers are persistent environments where malware, phishing attacks, and zero-day exploits can compromise your entire system. Even "Incognito" mode doesn't prevent cookies and session tokens from being hijacked.

### The Solution

EZBI automatically creates a disposable, isolated sandbox for every untrusted link you click. Instead of executing it in your real browser, the link opens in a server-side container and streams only the visual pixels to you.

## Key Features

- **Zero Local Execution**: Even zero-day browser exploits execute inside a container that's destroyed when closed
- **Session Hijack Protection**: Cookies and tokens never exist on your actual machine
- **Lightweight & Open-Source**: No enterprise paywall - available to all users
- **Automatic Risk Detection**: Identifies potentially malicious links from emails and messages
- **True Browser Isolation**: Server-side containers using Docker + Chromium

## Architecture

### Components

| Component        | Technology            | Purpose                        |
| ---------------- | --------------------- | ------------------------------ |
| **Frontend**     | Chrome Extension (JS) | Intercepts untrusted links     |
| **Orchestrator** | FastAPI (Python)      | Manages container lifecycle    |
| **Sandbox**      | Docker + NoVNC        | Headless Chromium instance     |
| **Streaming**    | WebSocket/WebRTC      | Sends visual feed to extension |

### System Flow

```
User clicks link
    ↓
Extension intercepts
    ↓
Orchestrator spins up container
    ↓
Headless Chromium loads URL
    ↓
noVNC streams pixels to user
    ↓
Tab closed → Container destroyed
```

## Installation

### Prerequisites

- Docker & Docker Compose
- Python 3.11+
- Chrome/Chromium browser
- Linux/macOS (Windows WSL2 supported)

### Quick Start

1. **Clone the Repository**

```bash
git clone https://github.com/yourusername/EZBI.git
cd EZBI
```

2. **Build the Sandbox Image**

```bash
docker build -f sandbox/Dockerfile -t ezbi-sandbox:latest .
```

3. **Start the Services**

```bash
docker-compose up -d
```

The backend will be available at `http://localhost:8000`

4. **Load the Extension**

- Open Chrome and go to `chrome://extensions/`
- Enable "Developer mode" (top right)
- Click "Load unpacked"
- Select the `extension/` folder

5. **Test It Out**

- Click the EZBI icon in your toolbar
- Visit any website and click external links
- They should open in a sandbox!

## Development Setup

### Backend Development

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r backend/requirements.txt

# Run development server
python backend/main.py
```

The API will be available at `http://localhost:8000`
API docs: `http://localhost:8000/docs`

### Extension Development

```bash
# No build step needed - just edit and reload!
# In Chrome:
# 1. Go to chrome://extensions/
# 2. Click the reload button on the EZBI extension
```

## API Documentation

### Health Check

```bash
GET /api/health
```

Response:

```json
{
  "status": "healthy",
  "docker": "ready",
  "service": "EZBI Backend v0.1.0"
}
```

### Create Sandbox

```bash
POST /api/containers/create
Content-Type: application/json

{
  "url": "https://example.com",
  "domain": "example.com",
  "timeout": 3600,
  "resolution": "1920x1080"
}
```

Response:

```json
{
  "container_id": "ezbi-abc12345",
  "status": "running",
  "stream_url": "http://localhost:6080/vnc.html?token=...",
  "created_at": "2024-03-04T10:30:00",
  "expires_at": "2024-03-04T11:30:00"
}
```

### Close Sandbox

```bash
DELETE /api/containers/{container_id}
```

## Configuration

Create a `.env` file based on `.env.example`:

```env
# Server
ENV=production
PORT=8000

# Docker
DOCKER_HOST=unix:///var/run/docker.sock
SANDBOX_IMAGE=ezbi-sandbox:latest

# NoVNC
NOVNC_PORT_START=6080
NOVNC_PORT_END=7080

# Container defaults
DEFAULT_TIMEOUT=3600
DEFAULT_RESOLUTION=1920x1080
```

## Security Considerations

### Current Implementation

- Containers are isolated from host system
- Each container has its own ephemeral filesystem
- Network isolation via Docker networks
- Automatic cleanup on expiration

### Production Hardening (TODO)

- [ ] Rate limiting on container creation
- [ ] User authentication & authorization
- [ ] Encrypted WebSocket connections (WSS)
- [ ] Network policies & firewall rules
- [ ] Container resource limits (CPU, RAM)
- [ ] Threat detection & logging
- [ ] Phishing database integration

## Project Structure

```
EZBI/
├── extension/              # Chrome Extension
│   ├── manifest.json
│   └── src/
│       ├── popup/         # Extension UI
│       ├── content/       # Content scripts
│       └── background/    # Service worker
├── backend/               # FastAPI Server
│   ├── main.py
│   ├── requirements.txt
│   ├── Dockerfile
│   └── app/
│       ├── models/        # Data models
│       ├── services/      # Business logic
│       └── routes/        # API endpoints
├── sandbox/               # Docker Sandbox
│   ├── Dockerfile
│   ├── entrypoint.sh
│   └── supervisor.conf
├── config/                # Configuration
└── docker-compose.yml
```

## Roadmap

### Phase 1: MVP ✅

- [x] Basic extension with link interception
- [x] Container orchestration system
- [x] NoVNC streaming
- [x] API backend

### Phase 2: Enhanced Security

- [ ] Phishing detection integration
- [ ] User authentication
- [ ] Threat reporting system
- [ ] Container sandboxing improvements

### Phase 3: UX & Performance

- [ ] WebRTC streaming (better performance)
- [ ] Extension UI improvements
- [ ] Settings & whitelisting
- [ ] Analytics dashboard

### Phase 4: Enterprise Features

- [ ] Multi-user support
- [ ] Team management
- [ ] Advanced logging & audit trails
- [ ] Custom policies

## Contributing

We welcome contributions! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

EZBI is licensed under the MIT License - see [LICENSE](LICENSE) for details.

## Support & Feedback

- 📧 Email: support@ezbi.dev
- 💬 GitHub Discussions
- 🐛 Bug Reports: GitHub Issues
- 💡 Feature Requests: GitHub Discussions

## Authors

Built with ❤️ by the EZBI team

## Disclaimer

EZBI is provided AS-IS for security research and educational purposes. While we've implemented industry best practices, no system is 100% secure. Always practice safe browsing habits.

---

**Made with 🛡️ for safer browsing**
