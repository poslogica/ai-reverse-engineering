# Ghidra analysis REST sidecar: the /v1 API ARTEX's ghidra_* tools expect,
# on top of basewarden-ghidra (Ghidra built from source, PyGhidra venv).
ARG GHIDRA_BASE=basewarden-ghidra:basewarden
FROM ${GHIDRA_BASE}

USER root
RUN mkdir -p /data/ghidra_projects/uploads /data/ghidra_projects/projects \
             /data/ghidra_projects/results \
    && chown -R 1001:1001 /data
COPY server.py /opt/sidecar/server.py

# PyGhidra discovers the JDK by running Ghidra's LaunchSupport with -save,
# which writes launch.properties into the install directory. The sidecar runs
# under the overlay's read-only root filesystem, so tell PyGhidra the JDK
# directly instead (JAVA_HOME_OVERRIDE is its supported bypass).
ENV JAVA_HOME_OVERRIDE=/opt/java/openjdk \
    SIDECAR_DATA_DIR=/data/ghidra_projects \
    PORT=9090 \
    PYTHONUNBUFFERED=1

USER ghidra
WORKDIR /data/ghidra_projects
EXPOSE 9090
HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --retries=3 \
    CMD ["/ghidra/venv/bin/python3", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9090/v1/health', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["/ghidra/venv/bin/python3", "/opt/sidecar/server.py"]
