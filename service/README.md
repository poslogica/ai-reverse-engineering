# Ghidra analysis REST and MCP service

The `/v1` API ARTEX's `ghidra_*` tools (and Rev·Deck's `webui/ghidra_client.py`)
call, implemented on PyGhidra over the
[`basewarden-ghidra`](https://github.com/poslogica/ghidra) image (Ghidra built
from source). It replaces the closed `biniamfd/ghidra-headless-rest` image, so
the whole service is built locally by basewarden.

One process, one port, both protocols: REST under `/v1/*` and MCP over
Streamable HTTP at `POST /mcp` (`status`, `analyze`, `job`, `summary`,
`functions`, `strings`, `imports`, `security`, `decompile`, `xrefs`, `cancel`).
There is no second MCP server — an agent and the web UI read the same jobs.

Endpoints: `GET /v1/health`, `/v1/version`, `/v1/capabilities`; `POST /v1/jobs`
(multipart `file`); `GET /v1/jobs`, `/v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel`;
`GET /v1/results/{id}/summary|functions|strings|imports|security/functions`;
`GET /v1/results/{id}/function/{addr}/decompile`; `GET /v1/results/{id}/xrefs/{addr}`.

Analysis is static and asynchronous, one job at a time. Results live under
`SIDECAR_DATA_DIR` (the `ghidra-data` volume; the variable keeps its historical
name), and finished jobs expire after `RETENTION_SECONDS`. The MCP `analyze`
tool reads only under `SHARED_DATA_DIR` (default `/app/data`), refusing paths
outside it.

This directory is the service's basewarden project. Run it with

    basewarden -C . build          # from the repository root
    ARTEX_DATA_DIR=/path/to/artex/data \
      docker compose -f service/docker-compose.yml -p ghidra up -d

on the external `ghidra-mcp` network (created with `--internal`), then join
that network from the consumer (ARTEX's `docker-compose.ghidra.yml`).
`service/test_mcp.py` covers the MCP protocol and path confinement without
Ghidra.

It runs as its own compose project on purpose: the consumer joins an external
network instead of sharing a stack, so either side can be restarted, upgraded
or removed without taking the other down.
