# Ghidra analysis REST sidecar: the /v1 API ARTEX's ghidra_* tools expect,
# on top of basewarden-ghidra (Ghidra built from source, PyGhidra venv).
ARG GHIDRA_BASE=basewarden-ghidra:basewarden
FROM ${GHIDRA_BASE}

USER root
RUN mkdir -p /data/ghidra_projects/uploads /data/ghidra_projects/projects \
             /data/ghidra_projects/results \
    && chown -R 1001:1001 /data
COPY server.py /opt/sidecar/server.py

ENV SIDECAR_DATA_DIR=/data/ghidra_projects \
    PORT=9090 \
    PYTHONUNBUFFERED=1

USER ghidra
WORKDIR /data/ghidra_projects
EXPOSE 9090
ENTRYPOINT ["/ghidra/venv/bin/python3", "/opt/sidecar/server.py"]
