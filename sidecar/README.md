# Ghidra analysis REST and MCP sidecar

The `/v1` API ARTEX's `ghidra_*` tools (and Rev·Deck's `webui/ghidra_client.py`)
call, implemented on PyGhidra over the
[`basewarden-ghidra`](https://github.com/poslogica/ghidra) image (Ghidra built
from source). It replaces the closed `biniamfd/ghidra-headless-rest` image so
the whole sidecar is built locally by basewarden. The same port also serves
MCP over Streamable HTTP at `POST /mcp` (`status`, `analyze`, `job`, `summary`,
`functions`, `strings`, `imports`, `security`, `decompile`, `xrefs`, `cancel`),
so an agent can use the analysis as MCP tools.

Endpoints: `GET /v1/health`, `/v1/version`, `/v1/capabilities`; `POST /v1/jobs`
(multipart `file`); `GET /v1/jobs`, `/v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel`;
`GET /v1/results/{id}/summary|functions|strings|imports|security/functions`;
`GET /v1/results/{id}/function/{addr}/decompile`; `GET /v1/results/{id}/xrefs/{addr}`.

Analysis is static and asynchronous, one job at a time. Results live under
`SIDECAR_DATA_DIR` (the `ghidra-data` volume), and finished jobs expire after
`RETENTION_SECONDS`. The MCP `analyze` tool reads only under
`SHARED_DATA_DIR` (default `/app/data`), refusing paths outside it.

This directory is also the sidecar's own basewarden project: run it with

    basewarden -C . build
    ARTEX_DATA_DIR=/path/to/artex/data \
      docker compose -f sidecar/docker-compose.yml -p ghidra up -d

on the external `ghidra-mcp` network (created with `--internal`), and join
that network from the consumer (ARTEX's `docker-compose.ghidra.yml`). `sidecar/test_mcp.py` covers
the MCP protocol and path confinement without Ghidra.
