# Biniam Demissie
# Phase 7: maintainer-owned web image. Non-root, built on the project's
# python-3.12 base, gunicorn, debug off, healthcheck. Root filesystem is
# read-only in compose; only the chats and log mounts are writable.
#
# The base is the catalogue's python-3.12 entry, built locally by basewarden
# like every other image in this fork, so nothing is pulled from Docker Hub.
# basewarden passes PYTHON_BASE from basewarden.json's baseArgs; a deployment
# pins the immutable tag basewarden records for that base, e.g.
#   basewarden-python-3.12:3.12.16-bw.2026-12-10T103032.4adc213a80cc
ARG PYTHON_BASE=basewarden-python-3.12:basewarden
FROM ${PYTHON_BASE}

# No .pyc, unbuffered stdout for prompt logs.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Create an unprivileged user and the writable data/log dirs it owns.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app /data/chats /var/log/revdeck \
    && chown -R appuser:appuser /app /data /var/log/revdeck

WORKDIR /app

# Install dependencies first for layer caching. Runtime deps only (no dev/test).
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

# Application code. This includes the vendored, integrity-checked Mermaid
# bundle under webui/static/vendor/mermaid/ (node_modules is .dockerignore'd —
# only the reproducible vendored output ships, never the dependency tree).
COPY webui/ /app/webui/

# Build-time integrity gate: verify every vendored Mermaid file matches the
# committed SHA-256 manifest, so a tampered/incomplete bundle fails the image
# build. No Node in the runtime image, so this uses Python (already present).
RUN python /app/webui/verify_vendor.py

ENV CHATS_DIR=/data/chats \
    HOST=0.0.0.0 \
    PORT=5000 \
    DEBUG=false \
    LOG_LEVEL=INFO \
    GUNICORN_BIND=0.0.0.0:5000

EXPOSE 5000
USER appuser
WORKDIR /app/webui

# Liveness check hits the local-only /healthz (no network dependency).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3).status==200 else 1)"

# Production WSGI server; never the Flask dev server.
CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi:app"]
