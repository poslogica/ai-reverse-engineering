"""Ghidra analysis REST sidecar.

A small, dependency-free HTTP service on top of PyGhidra, exposing the
`/v1` API ARTEX's ghidra_* tools (and Rev Deck's client) expect: upload a
binary, analyze it once, then query functions, strings, imports, xrefs,
decompiled functions and a deterministic attack-surface ranking.

Analysis is static and asynchronous: POST /v1/jobs queues the file and
returns a job id; the worker runs Ghidra's headless analyzer once per job.
Nothing is ever executed.

Environment:
    SIDECAR_DATA_DIR        writable directory for uploads/projects/results
                            (default /data/ghidra_projects)
    MAX_CONCURRENT_ANALYSES accepted for compatibility; analyses are serialized
    MAX_UPLOAD_SIZE         bytes, default 536870912 (512 MiB)
    ANALYSIS_TIMEOUT        seconds per analysis, default 1800
    RETENTION_SECONDS       how long finished jobs are kept, default 86400
    API_KEY                 when set, require Authorization: Bearer <key>
"""

import base64
import hashlib
import json
import os
import queue
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pyghidra

DATA_DIR = os.environ.get("SIDECAR_DATA_DIR", "/data/ghidra_projects")
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_SIZE", str(512 << 20)))
ANALYSIS_TIMEOUT = int(os.environ.get("ANALYSIS_TIMEOUT", "1800"))
RETENTION = int(os.environ.get("RETENTION_SECONDS", "86400"))
API_KEY = os.environ.get("API_KEY", "")

UPLOADS = os.path.join(DATA_DIR, "uploads")
PROJECTS = os.path.join(DATA_DIR, "projects")
RESULTS = os.path.join(DATA_DIR, "results")
for d in (DATA_DIR, UPLOADS, PROJECTS, RESULTS):
    os.makedirs(d, exist_ok=True)

GHIDRA_LOCK = threading.Lock()
JOBS = {}
BY_SHA = {}
QUEUE = queue.Queue()
VERSION = "1.0.0"
PYGHIDRA_VERSION = getattr(pyghidra, "__version__", "unknown")

# Deterministic attack-surface prior: dangerous callees weigh more than size.
WEIGHTS = {
    "system": (8, "command-execution", "can run shell commands"),
    "popen": (8, "command-execution", "can run shell commands"),
    "execve": (8, "command-execution", "can execute a program"),
    "execl": (8, "command-execution", "can execute a program"),
    "execlp": (8, "command-execution", "can execute a program"),
    "execvp": (8, "command-execution", "can execute a program"),
    "gets": (9, "memory-corruption", "unbounded read into a fixed buffer"),
    "strcpy": (6, "memory-corruption", "unbounded copy"),
    "strcat": (6, "memory-corruption", "unbounded concatenation"),
    "sprintf": (6, "memory-corruption", "unbounded formatting"),
    "setuid": (5, "privilege", "changes process privilege"),
    "setgid": (5, "privilege", "changes process privilege"),
    "alloca": (4, "memory-corruption", "stack allocation of a runtime size"),
    "scanf": (4, "input-parsing", "unbounded input parsing"),
    "sscanf": (4, "input-parsing", "input parsing"),
    "fscanf": (4, "input-parsing", "input parsing"),
    "memcpy": (3, "memory-corruption", "runtime-sized copy"),
    "rand": (3, "weak-randomness", "non-cryptographic randomness"),
    "srand": (3, "weak-randomness", "non-cryptographic randomness"),
    "getenv": (2, "environment", "reads the environment"),
    "dlopen": (3, "dynamic-loading", "loads code at runtime"),
    "printf": (2, "format-string", "formats output"),
    "fprintf": (2, "format-string", "formats output"),
    "strncpy": (2, "memory-corruption", "bounded copy"),
    "read": (1, "input", "reads input"),
    "recv": (1, "input", "reads input"),
}


def signature_of(func):
    try:
        return func.getPrototypeString(True, False)
    except Exception:  # noqa: BLE001 - the exact overload varies by Ghidra version
        try:
            return str(func.getSignature())
        except Exception:  # noqa: BLE001
            return func.getName()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def job_public(job, include_result=True):
    out = {
        "job_id": job["job_id"],
        "status": job["status"],
        "file_name": job.get("file_name"),
        "sha256": job.get("sha256"),
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "analysis_seconds": job.get("analysis_seconds"),
    }
    if job.get("error"):
        out["error"] = job["error"]
    if include_result and job["status"] == "done":
        out["summary"] = job.get("summary")
    return out


def result_json(job):
    path = os.path.join(RESULTS, job["job_id"] + ".json")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def analyze_upload(job):
    path = os.path.join(UPLOADS, job["job_id"] + ".bin")
    project_dir = os.path.join(PROJECTS, job["job_id"])
    started = time.time()
    with GHIDRA_LOCK:
        with pyghidra.open_program(
            path,
            project_location=project_dir,
            project_name="project",
            analyze=True,
        ) as flat:
            program = flat.getCurrentProgram()
            domain_path = program.getDomainFile().getPathname()
            functions = []
            by_addr = {}
            fm = program.getFunctionManager()
            for func in fm.getFunctions(True):
                entry = func.getEntryPoint()
                addr = entry.toString()
                calls = []
                if func.getCalledFunctions(None):
                    for callee in func.getCalledFunctions(None):
                        calls.append(callee.getName())
                functions.append(
                    {
                        "address": addr,
                        "name": func.getName(),
                        "signature": signature_of(func),
                        "size": int(func.getBody().getNumAddresses()),
                        "calls": calls,
                    }
                )
                by_addr[addr] = functions[-1]
            strings = []
            for data in program.getListing().getDefinedData(True):
                dtype = (data.getDataType().getName() or "").lower()
                if "string" not in dtype and "unicode" not in dtype:
                    continue
                value = data.getValue()
                if not isinstance(value, str):
                    continue
                strings.append(
                    {
                        "address": data.getAddress().toString(),
                        "value": value,
                        "type": data.getDataType().getName(),
                        "length": len(value),
                    }
                )
            imports = []
            seen = set()
            for sym in program.getSymbolTable().getExternalSymbols():
                name = sym.getName()
                lib = ""
                ns = sym.getParentNamespace()
                if ns is not None:
                    lib = ns.getName()
                key = (name, lib)
                if key in seen:
                    continue
                seen.add(key)
                imports.append({"name": name, "library": lib})
            security = []
            for func in functions:
                score = 0
                bands = set()
                reasons = []
                for callee in func["calls"]:
                    entry = WEIGHTS.get(callee) or WEIGHTS.get(callee.lstrip("_"))
                    if entry is None:
                        continue
                    weight, category, why = entry
                    score += weight
                    bands.add(category)
                    reasons.append(f"{callee}: {why}")
                if func["size"] >= 5000:
                    score += 1
                    reasons.append("large function body")
                score = min(score, 10)
                band = "critical" if score >= 8 else "high" if score >= 6 else "medium" if score >= 3 else "low"
                if score == 0:
                    continue
                security.append(
                    {
                        "address": func["address"],
                        "name": func["name"],
                        "score": score,
                        "band": band,
                        "categories": sorted(bands),
                        "reasons": reasons[:6],
                    }
                )
            security.sort(key=lambda f: (-f["score"], f["address"]))
            summary = {
                "job_id": job["job_id"],
                "file_name": job["file_name"],
                "sha256": job["sha256"],
                "architecture": str(program.getLanguage().getProcessor()),
                "bits": int(program.getAddressFactory().getDefaultAddressSpace().getSize()),
                "entry_point": program.getSymbolTable().getExternalEntryPointIterator().hasNext()
                and program.getSymbolTable().getExternalEntryPointIterator().next().toString()
                or "",
                "function_count": len(functions),
                "string_count": len(strings),
                "import_count": len(imports),
                "security_function_count": len(security),
            }
    result = {
        "summary": summary,
        "functions": functions,
        "strings": strings,
        "imports": imports,
        "security": security,
        "domain_path": domain_path,
    }
    out = os.path.join(RESULTS, job["job_id"] + ".json")
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(result, fh)
    os.replace(tmp, out)
    job["summary"] = summary
    job["analysis_seconds"] = round(time.time() - started, 1)


def worker():
    while True:
        job = QUEUE.get()
        try:
            job["status"] = "running"
            job["started_at"] = now()
            analyze_upload(job)
            job["status"] = "done"
        except Exception as exc:  # noqa: BLE001 - the job records why it failed
            job["status"] = "failed"
            job["error"] = str(exc)[:2000]
        finally:
            job["finished_at"] = now()
            QUEUE.task_done()


def with_program(job):
    """Reopen a finished job's Ghidra project and yield its Program."""
    project_dir = os.path.join(PROJECTS, job["job_id"])
    result = result_json(job) or {}
    domain_path = result.get("domain_path", "/" + (job.get("file_name") or "program"))
    project = pyghidra.open_project(os.path.join(project_dir, "project"), "project")
    return project, domain_path


def close_project(project):
    try:
        project.close()
    except Exception:  # noqa: BLE001
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "ghidra-sidecar/" + VERSION

    def log_message(self, fmt, *args):  # quieter logs
        pass

    def send_json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorize(self):
        if API_KEY and self.headers.get("Authorization") != f"Bearer {API_KEY}":
            self.send_json(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        if not self.authorize():
            return
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        query = parse_qs(parts.query)
        try:
            self.route_get(path, query)
        except Exception as exc:  # noqa: BLE001
            self.send_json(500, {"error": str(exc)})

    def do_POST(self):
        if not self.authorize():
            return
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        try:
            self.route_post(path)
        except Exception as exc:  # noqa: BLE001
            self.send_json(500, {"error": str(exc)})

    def page(self, query, items):
        offset = int(query.get("offset", ["0"])[0] or 0)
        limit = int(query.get("limit", ["200"])[0] or 200)
        limit = max(1, min(limit, 2000))
        return items[offset : offset + limit], offset, limit

    def route_get(self, path, query):
        if path == "/v1/health":
            return self.send_json(200, {"status": "ok", "version": VERSION, "ghidra": PYGHIDRA_VERSION})
        if path == "/v1/version":
            return self.send_json(200, {"version": VERSION, "ghidra": PYGHIDRA_VERSION})
        if path == "/v1/capabilities":
            return self.send_json(
                200,
                {
                    "capabilities": {
                        "analyze": True,
                        "decompile": True,
                        "functions": True,
                        "strings": True,
                        "imports": True,
                        "xrefs": True,
                        "security_scoring": True,
                        "cancel": True,
                    },
                    "max_upload_size": MAX_UPLOAD,
                    "max_concurrent_analyses": 1,
                },
            )
        if path == "/v1/jobs":
            jobs = sorted(JOBS.values(), key=lambda j: j.get("created_at") or "")
            status = query.get("status", [""])[0]
            if status:
                jobs = [j for j in jobs if j["status"] == status]
            page, _, _ = self.page(query, jobs)
            return self.send_json(200, {"jobs": [job_public(j) for j in page], "total": len(jobs)})
        m = re.match(r"^/v1/jobs/([A-Za-z0-9_-]+)$", path)
        if m:
            job = JOBS.get(m.group(1))
            if not job:
                return self.send_json(404, {"error": "job not found"})
            return self.send_json(200, job_public(job))
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/summary$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            return self.send_json(200, result_json(job)["summary"])
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/functions$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            items = result_json(job)["functions"]
            q = query.get("q", [""])[0].strip().lower()
            if q:
                items = [f for f in items if q in f["name"].lower() or q in f["address"].lower()]
            page, _, _ = self.page(query, items)
            return self.send_json(200, {"functions": page, "total": len(items)})
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/strings$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            items = result_json(job)["strings"]
            min_length = int(query.get("min_length", ["0"])[0] or 0)
            if min_length:
                items = [s for s in items if s["length"] >= min_length]
            page, _, _ = self.page(query, items)
            return self.send_json(200, {"strings": page, "total": len(items)})
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/imports$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            items = result_json(job)["imports"]
            page, _, _ = self.page(query, items)
            return self.send_json(200, {"imports": page, "total": len(items)})
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/security/functions$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            items = result_json(job)["security"]
            band = query.get("band", [""])[0]
            category = query.get("category", [""])[0]
            q = query.get("q", [""])[0].strip().lower()
            min_score = int(query.get("min_score", ["0"])[0] or 0)
            if band:
                items = [f for f in items if f["band"] == band]
            if category:
                items = [f for f in items if category in f["categories"]]
            if q:
                items = [f for f in items if q in f["name"].lower() or q in f["address"].lower()]
            if min_score:
                items = [f for f in items if f["score"] >= min_score]
            page, _, _ = self.page(query, items)
            return self.send_json(200, {"functions": page, "total": len(items)})
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/function/([0-9a-fA-Fx:]+)/decompile$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            return self.send_json(200, self.decompile(job, m.group(2)))
        m = re.match(r"^/v1/results/([A-Za-z0-9_-]+)/xrefs/([0-9a-fA-Fx:]+)$", path)
        if m:
            job = self.done_job(m.group(1))
            if not job:
                return
            return self.send_json(200, self.xrefs(job, m.group(2)))
        return self.send_json(404, {"error": "not found"})

    def done_job(self, job_id):
        job = JOBS.get(job_id)
        if not job:
            self.send_json(404, {"error": "job not found"})
            return None
        if job["status"] != "done":
            self.send_json(409, {"error": f"job is {job['status']}"})
            return None
        return job

    def route_post(self, path):
        if path == "/v1/jobs":
            return self.upload()
        m = re.match(r"^/v1/jobs/([A-Za-z0-9_-]+)/cancel$", path)
        if m:
            job = JOBS.get(m.group(1))
            if not job:
                return self.send_json(404, {"error": "job not found"})
            if job["status"] in ("queued", "running"):
                job["status"] = "cancelled"
            return self.send_json(200, job_public(job))
        return self.send_json(404, {"error": "not found"})

    def read_multipart(self):
        ctype = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ctype:
            return None, None
        boundary = ctype.split("boundary=")[-1].strip().strip('"').encode()
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_UPLOAD + 4096:
            raise ValueError("upload exceeds the size limit")
        body = self.rfile.read(length)
        for part in body.split(b"--" + boundary):
            if b"Content-Disposition" not in part or b"filename=" not in part:
                continue
            header, _, data = part.partition(b"\r\n\r\n")
            match = re.search(rb'filename="([^"]*)"', header) or re.search(rb"filename=([^;\s]+)", header)
            name = match.group(1).decode() if match else "upload.bin"
            data = data.rstrip(b"\r\n")
            return name, data
        return None, None

    def upload(self):
        name, data = self.read_multipart()
        if data is None:
            return self.send_json(400, {"error": 'expected multipart field "file"'})
        if not data:
            return self.send_json(400, {"error": "empty upload"})
        sha = hashlib.sha256(data).hexdigest()
        existing = BY_SHA.get(sha)
        if existing and existing["status"] != "failed":
            return self.send_json(
                200,
                {
                    "job_id": existing["job_id"],
                    "status": existing["status"],
                    "cache_hit": True,
                    "reused_job_id": existing["job_id"],
                },
            )
        job_id = uuid.uuid4().hex[:12]
        with open(os.path.join(UPLOADS, job_id + ".bin"), "wb") as fh:
            fh.write(data)
        job = {
            "job_id": job_id,
            "status": "queued",
            "file_name": os.path.basename(name or "upload.bin"),
            "sha256": sha,
            "created_at": now(),
        }
        JOBS[job_id] = job
        BY_SHA[sha] = job
        QUEUE.put(job)
        return self.send_json(200, {"job_id": job_id, "status": "queued"})

    def decompile(self, job, addr):
        from ghidra.util.task import ConsoleTaskMonitor
        from ghidra.app.decompiler import DecompInterface

        with GHIDRA_LOCK:
            project, domain_path = with_program(job)
            try:
                with pyghidra.program_context(project, domain_path) as program:
                    func = program.getFunctionManager().getFunctionAt(
                        program.getAddressFactory().getDefaultAddressSpace().getAddress(addr)
                    )
                    if func is None:
                        return {"address": addr, "name": "", "decompiled": "", "error": "no function at that address"}
                    di = DecompInterface()
                    di.openProgram(program)
                    try:
                        res = di.decompileFunction(func, 60, ConsoleTaskMonitor())
                        text = res.getDecompiledFunction().getC() if res.decompileCompleted() else ""
                    finally:
                        di.dispose()
                    return {"address": addr, "name": func.getName(), "decompiled": text}
            finally:
                close_project(project)

    def xrefs(self, job, addr):
        with GHIDRA_LOCK:
            project, domain_path = with_program(job)
            try:
                with pyghidra.program_context(project, domain_path) as program:
                    target = program.getAddressFactory().getDefaultAddressSpace().getAddress(addr)
                    refs = []
                    for ref in program.getReferenceManager().getReferencesTo(target):
                        src = ref.getFromAddress()
                        func = program.getFunctionManager().getFunctionContaining(src)
                        refs.append(
                            {
                                "from": src.toString(),
                                "type": ref.getReferenceType().toString(),
                                "function": func.getName() if func else "",
                            }
                        )
                    return {"address": addr, "xrefs": refs}
            finally:
                close_project(project)


def retention_loop():
    while True:
        time.sleep(600)
        cutoff = time.time() - RETENTION
        for job_id, job in list(JOBS.items()):
            created = job.get("created_at")
            if not created:
                continue
            try:
                t = time.mktime(time.strptime(created, "%Y-%m-%dT%H:%M:%SZ"))
            except ValueError:
                continue
            if t < cutoff:
                JOBS.pop(job_id, None)
                for path in (
                    os.path.join(RESULTS, job_id + ".json"),
                    os.path.join(UPLOADS, job_id + ".bin"),
                ):
                    try:
                        os.remove(path)
                    except OSError:
                        pass


def main():
    pyghidra.start()
    threading.Thread(target=worker, daemon=True).start()
    threading.Thread(target=retention_loop, daemon=True).start()
    port = int(os.environ.get("PORT", "9090"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"ghidra sidecar {VERSION} on :{port}, pyghidra {PYGHIDRA_VERSION}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
