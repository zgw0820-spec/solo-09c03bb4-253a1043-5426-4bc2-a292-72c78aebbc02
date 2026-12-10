"""HTTP API for the artifact repository (stdlib http.server, no third-party deps)."""
from __future__ import annotations

import json
import shutil
import signal
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .engine import Engine
from .model import (
    MAX_REQUEST_BYTES,
    ArtRepoError,
    BadRequest,
    NotFound,
)

API = "/api/v1"


class RepoHandler(BaseHTTPRequestHandler):
    engine: Engine = None  # type: ignore[assignment]

    server_version = "ArtRepo/1.0"
    protocol_version = "HTTP/1.1"

    # -- plumbing -----------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:  # concise access log to stderr
        try:
            print(f"[http] {self.address_string()} {self.command} {self.path} -> {fmt % args}",
                  flush=True)
        except Exception:
            pass

    def _send_json(self, status: int, obj: dict | list, extra_headers: dict[str, str] | None = None) -> None:
        data = json.dumps(obj, sort_keys=False, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-ArtRepo-Revision", str(self.engine.health()["revision"]))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_error(self, exc: ArtRepoError) -> None:
        self._send_json(exc.status, {"ok": False, "error": exc.to_dict()})

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise BadRequest("request body must be a JSON object")
        if length > MAX_REQUEST_BYTES:
            from .model import PayloadTooLarge

            raise PayloadTooLarge(f"request body exceeds {MAX_REQUEST_BYTES} bytes",
                                  {"size": length, "max": MAX_REQUEST_BYTES})
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BadRequest(f"request body is not valid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise BadRequest("request body must be a JSON object")
        return obj

    def _query(self, key: str) -> str | None:
        qs = parse_qs(urlsplit(self.path).query)
        vals = qs.get(key)
        return vals[0] if vals else None

    def _send_package_bytes(self, rec) -> None:
        path = self.engine.blob_path_for(rec)
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("ETag", f'"{rec.sha256}"')
        self.send_header("X-Package-Name", rec.name)
        self.send_header("X-Package-Version", rec.version)
        self.send_header("X-Package-Sha256", rec.sha256)
        self.send_header("X-Package-Size", str(rec.size))
        self.send_header("Cache-Control", "private, immutable")
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            with open(path, "rb") as fh:
                shutil.copyfileobj(fh, self.wfile, length=1 << 20)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # -- entry points -------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    # -- routing ------------------------------------------------------------

    def _dispatch(self, method: str) -> None:
        try:
            path = urlsplit(self.path).path.rstrip("/") or "/"
            if path != "/" and path.endswith("/"):
                path = path.rstrip("/")
            q = lambda k: self._query(k)  # noqa: E731

            if path == "/healthz":
                h = self.engine.health()
                self._send_json(200, h)
                return

            if path == f"{API}/state":
                self._send_json(200, self.engine.health())
                return

            if path == f"{API}/catalog":
                self._send_json(200, self.engine.catalog())
                return

            if path == f"{API}/resolve" and method == "GET":
                name, version = q("name"), q("version")
                if not name or not version:
                    raise BadRequest("resolve requires ?name= and ?version=")
                self._send_json(200, self.engine.resolve_current(name, version))
                return

            if path == f"{API}/transactions" and method == "POST":
                result = self.engine.submit_transaction(self._read_json())
                self._send_json(201 if not result.get("idempotent") else 200, result)
                return

            if path == f"{API}/snapshots":
                if method == "GET":
                    self._send_json(200, {"snapshots": self.engine.list_snapshots()})
                    return
                if method == "POST":
                    body = self._read_json() if self.headers.get("Content-Length") else {}
                    label = body.get("label") if isinstance(body, dict) else None
                    snap = self.engine.create_snapshot(str(label) if label else None)
                    self._send_json(201, {"ok": True, **snap.descriptor(),
                                          "manifest": snap.manifest})
                    return

            # /snapshots/<sid>...
            parts = path.split("/")
            # ['', 'api', 'v1', 'snapshots', '<sid>', ...rest]
            if len(parts) >= 5 and parts[1] == "api" and parts[2] == "v1" and parts[3] == "snapshots":
                sid = parts[4]
                rest = parts[5:]
                if not rest and method == "GET":
                    snap = self.engine.get_snapshot(sid)
                    self._send_json(200, snap.descriptor())
                    return
                if not rest and method == "DELETE":
                    self._send_json(200, self.engine.close_snapshot(sid))
                    return
                if rest == ["catalog"] and method == "GET":
                    snap = self.engine.get_snapshot(sid)
                    self._send_json(200, snap.manifest)
                    return
                if rest == ["resolve"] and method == "GET":
                    name, version = q("name"), q("version")
                    if not name or not version:
                        raise BadRequest("resolve requires ?name= and ?version=")
                    self._send_json(200, self.engine.resolve_snapshot(sid, name, version))
                    return
                if len(rest) == 3 and rest[0] == "resolve" and method == "GET":
                    self._send_json(200, self.engine.resolve_snapshot(sid, rest[1], rest[2]))
                    return
                if len(rest) >= 2 and rest[0] == "packages":
                    name, version = rest[1], rest[2] if len(rest) >= 3 else ""
                    body = len(rest) == 4 and rest[3] == "body"
                    if len(rest) == 3 and method in ("GET", "HEAD"):
                        rec = self.engine.snapshot_record(sid, name, version)
                        self._send_json(200, rec.to_dict())
                        return
                    if body and len(rest) == 4 and method in ("GET", "HEAD"):
                        rec = self.engine.snapshot_record(sid, name, version)
                        self._send_package_bytes(rec)
                        return

            # /packages/<name>/<version>[/body]
            if len(parts) >= 4 and parts[1] == "api" and parts[2] == "v1" and parts[3] == "packages":
                name = parts[4] if len(parts) > 4 else ""
                version = parts[5] if len(parts) > 5 else ""
                tail = parts[6] if len(parts) > 6 else ""
                if method in ("GET", "HEAD") and not tail:
                    rec = self.engine.get_current_record(name, version)
                    self._send_json(200, rec.to_dict())
                    return
                if method in ("GET", "HEAD") and tail == "body":
                    rec = self.engine.get_current_record(name, version)
                    self._send_package_bytes(rec)
                    return

            if path == f"{API}/admin/storage" and method == "GET":
                self._send_json(200, self.engine.storage_stats())
                return

            if path == f"{API}/admin/compact" and method == "POST":
                self._send_json(200, self.engine.compact())
                return

            if path == f"{API}/admin/recover" and method == "POST":
                report = self.engine.recover_live()
                self._send_json(200, {"ok": True, "recovery": report})
                return

            raise NotFound(f"no such route: {self.command} {path}")

        except ArtRepoError as exc:
            try:
                self._send_error(exc)
            except (BrokenPipeError, ConnectionResetError):
                pass
        except Exception as exc:  # noqa: BLE001 - last-resort boundary
            traceback.print_exc()
            try:
                self._send_json(500, {"ok": False,
                                      "error": {"code": "INTERNAL_ERROR",
                                                "message": str(exc)}})
            except (BrokenPipeError, ConnectionResetError):
                pass


def build_server(host: str, port: int, engine: Engine) -> ThreadingHTTPServer:
    handler = type("RepoHandlerBound", (RepoHandler,), {"engine": engine})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    httpd.allow_reuse_address = True
    return httpd


def serve(host: str, port: int, data_dir: str) -> None:
    engine = Engine(data_dir)
    httpd = build_server(host, port, engine)
    actual_port = httpd.server_address[1]
    print(f"artrepo {__import__('artrepo').__version__} listening on http://{host}:{actual_port} "
          f"(data={data_dir})", flush=True)

    # Docker Compose `stop` sends SIGTERM; turn it into the same clean path as Ctrl-C.
    def _term_to_keyboard(_signum, _frame):
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGTERM, _term_to_keyboard)
    except (ValueError, OSError):
        pass  # not the main thread / platform without SIGTERM

    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nshutting down...", flush=True)
    finally:
        httpd.shutdown()
        httpd.server_close()
        engine.close()
