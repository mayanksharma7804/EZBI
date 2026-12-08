# EZBI gateway + egress proxy (same image, different command; see compose.yaml)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /opt/ezbi
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin ezbi
COPY sandbox/seccomp/chromium.json /etc/ezbi/seccomp/chromium.json

EXPOSE 8000 3128
CMD ["ezbi", "gateway"]
