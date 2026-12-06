# Ghidra analysis REST sidecar

The `/v1` API ARTEX's `ghidra_*` tools (and Rev·Deck's `webui/ghidra_client.py`)
call, implemented on PyGhidra over the
[`basewarden-ghidra`](https://github.com/poslogica/ghidra) image (Ghidra built
from source). It replaces the closed `biniamfd/ghidra-headless-rest` image so
the whole sidecar is built locally by basewarden.

Endpoints: `GET /v1/health`, `/v1/version`, `/v1/capabilities`; `POST /v1/jobs`
(multipart `file`); `GET /v1/jobs`, `/v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel`;
`GET /v1/results/{id}/summary|functions|strings|imports|security/functions`;
`GET /v1/results/{id}/function/{addr}/decompile`; `GET /v1/results/{id}/xrefs/{addr}`.

Analysis is static and asynchronous, one job at a time. Results live under
`SIDECAR_DATA_DIR` (the `ghidra-data` volume), and finished jobs expire after
`RETENTION_SECONDS`.
