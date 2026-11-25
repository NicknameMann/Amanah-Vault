"""
AMANAH Vault - Web Security Hardening Utilities
Mengacu pada OWASP Top 10:2025, OWASP HTTP Headers Cheat Sheet, dan OWASP File Upload Cheat Sheet.
"""

import os
import re
import time
import uuid
import hmac
import asyncio
from collections import deque
from typing import Deque, Dict, Tuple

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

ALLOWED_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".txt", ".jpg", ".jpeg", ".png"}

# Magic bytes (file signatures) untuk mencegah file spoofing (ekstensi palsu)
MAGIC_SIGNATURES = {
    ".pdf": (b"%PDF-",),
    ".docx": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".xlsx": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
}


def sanitize_filename(raw_filename: str) -> Tuple[str, str]:
    """
    Membersihkan nama berkas dari karakter path traversal (../, /, \\), null byte,
    dan karakter kontrol. Mengembalikan (safe_filename, lower_extension).
    """
    if not raw_filename:
        raise HTTPException(status_code=400, detail="Nama berkas tidak boleh kosong.")

    # Hapus null byte & ambil basename saja
    cleaned = raw_filename.replace("\x00", "").strip()
    cleaned = os.path.basename(cleaned.replace("\\", "/"))
    cleaned = re.sub(r"[^A-Za-z0-9._\-\s()]", "_", cleaned).strip(" .")

    if not cleaned:
        raise HTTPException(status_code=400, detail="Nama berkas tidak valid.")

    if len(cleaned) > 180:
        stem, ext = os.path.splitext(cleaned)
        cleaned = stem[: 180 - len(ext)] + ext

    ext = os.path.splitext(cleaned)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Format berkas '{ext or 'tanpa ekstensi'}' tidak didukung. Format yang diizinkan: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )
    return cleaned, ext


def validate_magic_bytes(ext: str, content: bytes) -> None:
    """
    Memverifikasi kesesuaian magic bytes konten berkas dengan ekstensi yang diklaim
    untuk mencegah unggahan skrip/executable yang disamarkan (MIME/extension spoofing).
    """
    if ext == ".txt":
        if b"\x00" in content[:4096]:
            raise HTTPException(status_code=400, detail="Berkas .txt mengandung byte biner (NUL) yang tidak valid.")
        try:
            content[:4096].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="Berkas .txt harus menggunakan encoding UTF-8 yang valid.") from exc
        return

    sigs = MAGIC_SIGNATURES.get(ext)
    if sigs and not any(content.startswith(sig) for sig in sigs):
        raise HTTPException(
            status_code=400,
            detail=f"Tanda tangan biner (magic bytes) berkas tidak sesuai dengan format '{ext}'. Unggahan ditolak demi keamanan.",
        )


def validate_uuid(doc_id: str) -> str:
    """Memastikan doc_id adalah UUID yang sah untuk mencegah path traversal & injection."""
    try:
        parsed = uuid.UUID(doc_id)
        return str(parsed)
    except (ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail="Format ID dokumen tidak valid (harus UUID).") from exc


def ensure_safe_storage_path(base_dir: str, target_path: str) -> str:
    """Memastikan target_path benar-benar berada di dalam base_dir (anti path traversal)."""
    real_base = os.path.realpath(base_dir)
    real_target = os.path.realpath(target_path)
    if os.path.commonpath([real_base, real_target]) != real_base:
        raise HTTPException(status_code=400, detail="Akses jalur penyimpanan tidak sah.")
    return real_target


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Menambahkan HTTP Security Headers standar OWASP pada setiap respons."""

    def __init__(self, app, enable_hsts: bool = False):
        super().__init__(app)
        self.enable_hsts = enable_hsts

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        if self.enable_hsts:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


class SlidingWindowRateLimitMiddleware(BaseHTTPMiddleware):
    """Rate limiter berbasis IP (sliding window) untuk mencegah brute-force dan upload flooding."""

    def __init__(self, app, max_requests: int = 30, window_seconds: int = 60):
        super().__init__(app)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_tracked_clients = 10_000
        self._hits: Dict[str, Deque[float]] = {}

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path.startswith("/api/") and request.url.path != "/api/v1/health":
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            if client_ip not in self._hits:
                if len(self._hits) >= self.max_tracked_clients:
                    expired = [ip for ip, hits in self._hits.items() if not hits or now - hits[-1] >= self.window_seconds]
                    for ip in expired:
                        self._hits.pop(ip, None)
                    if len(self._hits) >= self.max_tracked_clients:
                        return JSONResponse(status_code=429, content={"detail": "Rate limit sementara penuh."})
                self._hits[client_ip] = deque()
            bucket = self._hits[client_ip]
            while bucket and (now - bucket[0]) > self.window_seconds:
                bucket.popleft()
            if not bucket:
                self._hits.pop(client_ip, None)
                self._hits[client_ip] = bucket
            if len(bucket) >= self.max_requests:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Terlalu banyak permintaan. Silakan coba lagi beberapa saat."},
                )
            bucket.append(now)
        return await call_next(request)


class ApiTokenMiddleware(BaseHTTPMiddleware):
    """Bearer-token gate for API routes; production startup requires this to be enabled."""

    def __init__(self, app, token: str = ""):
        super().__init__(app)
        self.token = token

    async def dispatch(self, request: Request, call_next) -> Response:
        if not self.token or request.url.path == "/api/v1/health" or request.method == "OPTIONS":
            return await call_next(request)
        if request.url.path.startswith("/api/"):
            authorization = request.headers.get("authorization", "")
            scheme, _, supplied = authorization.partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(supplied, self.token):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Token akses tidak valid atau belum diberikan."},
                    headers={"WWW-Authenticate": "Bearer"},
                )
        return await call_next(request)


class RequestBodyLimitMiddleware:
    """Enforce wire-size caps before multipart/JSON parsers can spool oversized bodies."""

    def __init__(self, app, upload_limit: int, recover_limit: int = 256 * 1024):
        self.app = app
        self.limits = {
            "/api/v1/encrypt": upload_limit,
            "/api/v1/recover": recover_limit,
        }

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            return await self.app(scope, receive, send)
        limit = self.limits.get(scope.get("path", ""))
        if limit is None:
            return await self.app(scope, receive, send)

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        declared = headers.get(b"content-length")
        if declared:
            try:
                if int(declared) > limit:
                    return await self._too_large(scope, receive, send)
            except ValueError:
                return await self._too_large(scope, receive, send)

        total = 0
        response_started = False
        over_limit = False

        async def limited_receive():
            nonlocal total, over_limit
            message = await receive()
            if message.get("type") == "http.request":
                total += len(message.get("body", b""))
                if total > limit:
                    over_limit = True
                    raise _RequestTooLarge()
            return message

        async def tracked_send(message):
            nonlocal response_started
            if over_limit:
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _RequestTooLarge:
            over_limit = True
        if over_limit and not response_started:
            await self._too_large(scope, receive, send)

    @staticmethod
    async def _too_large(scope, receive, send):
        response = JSONResponse(
            status_code=413,
            content={"detail": "Ukuran permintaan melewati batas yang diizinkan."},
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            },
        )
        await response(scope, receive, send)


class _RequestTooLarge(Exception):
    pass


class RequestConcurrencyLimitMiddleware:
    """Bound concurrent memory-heavy encrypt/recover requests per application worker."""

    def __init__(self, app, max_concurrent: int = 1):
        self.app = app
        self.semaphores = {
            "/api/v1/encrypt": asyncio.Semaphore(max_concurrent),
            "/api/v1/recover": asyncio.Semaphore(max_concurrent),
        }

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("method") == "POST":
            semaphore = self.semaphores.get(scope.get("path", ""))
            if semaphore is not None:
                async with semaphore:
                    return await self.app(scope, receive, send)
        return await self.app(scope, receive, send)
