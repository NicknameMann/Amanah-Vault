"""
AMANAH Vault - Hardened FastAPI Application
Dilengkapi:
- Restricted CORS (tanpa wildcard '*' pada kredensial)
- OWASP Security Headers & Cache-Control: no-store
- Sliding-Window Rate Limiting (anti brute-force & upload flooding)
- Streaming chunked upload dengan batas 50 MB sebelum penuh di RAM (anti OOM DoS)
- Validasi ekstensi + magic bytes + sanitasi nama file + validasi UUIDv4
- Constant-time checksum & SHA-256 verification
"""

import os
import stat
import time
import urllib.parse
import uuid

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from .crypto_engine import (
    compute_sha256,
    decrypt_document_aes_gcm,
    encrypt_document_aes_gcm,
    verify_sha256_constant_time,
)
from .database import MetadataDatabase
from .models import EncryptResponse, RecoverRequest, ShareItem
from .security import (
    ApiTokenMiddleware,
    RequestBodyLimitMiddleware,
    RequestConcurrencyLimitMiddleware,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimitMiddleware,
    ensure_safe_storage_path,
    sanitize_filename,
    validate_magic_bytes,
    validate_uuid,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORAGE_DIR = os.environ.get("AMANAH_STORAGE_DIR", os.path.join(BASE_DIR, "storage", "ciphertext"))
DB_PATH = os.environ.get("DATABASE_URL") or os.environ.get("AMANAH_DB_PATH", os.path.join(BASE_DIR, "storage", "amanah_metadata.db"))
ENVIRONMENT = os.environ.get("ENVIRONMENT", "production").lower()
ENABLE_HSTS = os.environ.get("ENABLE_HSTS", "false").lower() == "true"
API_TOKEN = os.environ.get("AMANAH_API_TOKEN", "")
RATE_LIMIT_MAX = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "60"))
MAX_CONCURRENT_CRYPTO_REQUESTS = int(os.environ.get("MAX_CONCURRENT_CRYPTO_REQUESTS", "1"))
if RATE_LIMIT_MAX < 1 or not 1 <= MAX_CONCURRENT_CRYPTO_REQUESTS <= 4:
    raise RuntimeError("Konfigurasi batas request tidak valid.")
configured_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
if API_TOKEN and not API_TOKEN.isascii():
    raise RuntimeError("AMANAH_API_TOKEN harus menggunakan karakter ASCII.")
if ENVIRONMENT == "production":
    if len(API_TOKEN) < 32 or not API_TOKEN.isascii():
        raise RuntimeError("Production memerlukan AMANAH_API_TOKEN ASCII minimal 32 karakter.")
    if not ENABLE_HSTS:
        raise RuntimeError("Production memerlukan ENABLE_HSTS=true dan TLS pada reverse proxy.")
    if not configured_origins:
        raise RuntimeError("Production memerlukan ALLOWED_ORIGINS eksplisit.")
    if any(not origin.startswith("https://") for origin in configured_origins):
        raise RuntimeError("Semua ALLOWED_ORIGINS production harus menggunakan HTTPS.")
ALLOWED_ORIGINS = configured_origins or ["http://localhost:5173", "http://127.0.0.1:5173"]

MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB
UPLOAD_CHUNK_SIZE = 1024 * 1024         # 1 MB chunks

os.makedirs(STORAGE_DIR, mode=0o700, exist_ok=True)
os.chmod(STORAGE_DIR, 0o700)
db = MetadataDatabase(DB_PATH)

app = FastAPI(
    title="AMANAH Vault API",
    description="Sistem Perlindungan dan Pemulihan Dokumen Digital dengan AES-256-GCM dan Shamir Secret Sharing (3-of-5)",
    version="1.1.0-secure",
    openapi_url=None if ENVIRONMENT == "production" else "/openapi.json",
    docs_url=None if ENVIRONMENT == "production" else "/docs",
    redoc_url=None if ENVIRONMENT == "production" else "/redoc",
)

app.add_middleware(RequestConcurrencyLimitMiddleware, max_concurrent=MAX_CONCURRENT_CRYPTO_REQUESTS)
app.add_middleware(RequestBodyLimitMiddleware, upload_limit=MAX_FILE_SIZE_BYTES + 1024 * 1024)
app.add_middleware(ApiTokenMiddleware, token=API_TOKEN)
app.add_middleware(SlidingWindowRateLimitMiddleware, max_requests=RATE_LIMIT_MAX, window_seconds=60)
app.add_middleware(SecurityHeadersMiddleware, enable_hsts=ENABLE_HSTS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
    expose_headers=[
        "Content-Disposition",
        "X-Auth-Tag-Verified",
        "X-SHA256-Match",
        "X-SHA256-Original",
        "X-SHA256-Recovered",
        "X-Process-Time-Ms",
    ],
)


async def _read_upload_with_limit(file: UploadFile, max_bytes: int) -> bytes:
    """Membaca berkas unggahan per-chunk dan langsung menolak jika melewati max_bytes (anti OOM DoS)."""
    chunks = []
    total = 0
    while True:
        chunk = await file.read(UPLOAD_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="Ukuran berkas melebihi batas maksimum 50 MB.")
        chunks.append(chunk)
    return b"".join(chunks)


@app.get("/api/v1/health")
def health_check():
    return {"status": "ok", "service": "AMANAH Vault", "scheme": "AES-256-GCM + Shamir-3-of-5"}


@app.get("/api/v1/documents")
def list_documents():
    return {"documents": db.list_documents()}


@app.post("/api/v1/demo/tamper/{doc_id}")
def demo_tamper_ciphertext(doc_id: str):
    """Flip one ciphertext bit for a local classroom demonstration only."""
    if ENVIRONMENT != "development":
        raise HTTPException(status_code=404, detail="Fitur demo tidak tersedia.")
    valid_doc_id = validate_uuid(doc_id)
    meta = db.get_document(valid_doc_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Dokumen tidak ditemukan.")
    path = ensure_safe_storage_path(STORAGE_DIR, meta["ciphertext_path"])
    with open(path, "r+b") as encrypted_file:
        first_byte = encrypted_file.read(1)
        if not first_byte:
            raise HTTPException(status_code=400, detail="Ciphertext kosong.")
        encrypted_file.seek(0)
        encrypted_file.write(bytes([first_byte[0] ^ 1]))
    return {"status": "tampered", "bytes_changed": 1}


@app.post("/api/v1/demo/restore/{doc_id}")
def demo_restore_ciphertext(doc_id: str):
    """Undo the demo's one-bit flip so the stored document remains recoverable."""
    if ENVIRONMENT != "development":
        raise HTTPException(status_code=404, detail="Fitur demo tidak tersedia.")
    valid_doc_id = validate_uuid(doc_id)
    meta = db.get_document(valid_doc_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Dokumen tidak ditemukan.")
    path = ensure_safe_storage_path(STORAGE_DIR, meta["ciphertext_path"])
    with open(path, "r+b") as encrypted_file:
        first_byte = encrypted_file.read(1)
        if not first_byte:
            raise HTTPException(status_code=400, detail="Ciphertext kosong.")
        encrypted_file.seek(0)
        encrypted_file.write(bytes([first_byte[0] ^ 1]))
    return {"status": "restored", "bytes_restored": 1}


@app.post("/api/v1/encrypt", response_model=EncryptResponse)
async def encrypt_document(file: UploadFile = File(...)):
    start_t = time.perf_counter()
    safe_filename, ext = sanitize_filename(file.filename or "")
    plaintext = await _read_upload_with_limit(file, MAX_FILE_SIZE_BYTES)
    if len(plaintext) == 0:
        raise HTTPException(status_code=400, detail="Berkas kosong tidak dapat dienkripsi.")

    # Verifikasi magic bytes agar tidak bisa spoofing ekstensi
    validate_magic_bytes(ext, plaintext)

    doc_id = str(uuid.uuid4())
    aad = f"{doc_id}:{safe_filename}".encode("utf-8")

    result = encrypt_document_aes_gcm(
        plaintext=plaintext,
        associated_data=aad,
        threshold=3,
        num_shares=5,
    )

    ciphertext_path = ensure_safe_storage_path(STORAGE_DIR, os.path.join(STORAGE_DIR, f"{doc_id}.enc"))
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(ciphertext_path, open_flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as encrypted_file:
            encrypted_file.write(result["ciphertext"])
        nonce_hex = result["nonce"].hex()
        auth_tag_hex = result["auth_tag"].hex()

        db.insert_document(
            {
                "doc_id": doc_id,
                "original_filename": safe_filename,
                "mime_type": file.content_type or "application/octet-stream",
                "file_size": len(plaintext),
                "ciphertext_size": len(result["ciphertext"]),
                "ciphertext_path": ciphertext_path,
                "nonce_hex": nonce_hex,
                "auth_tag_hex": auth_tag_hex,
                "sha256_original": result["sha256_original"],
                "threshold_k": 3,
                "total_n": 5,
            }
        )
    except Exception:
        try:
            os.unlink(ciphertext_path)
        except FileNotFoundError:
            pass
        raise

    share_items = [
        ShareItem(
            doc_id=doc_id,
            scheme="Shamir-3-of-5",
            share_index=idx,
            share_value_hex=val.hex(),
            checksum_sha256=compute_sha256(val),
        )
        for idx, val in result["shares"]
    ]

    return EncryptResponse(
        doc_id=doc_id,
        original_filename=safe_filename,
        mime_type=file.content_type or "application/octet-stream",
        file_size=len(plaintext),
        ciphertext_size=len(result["ciphertext"]),
        nonce_hex=nonce_hex,
        auth_tag_hex=auth_tag_hex,
        sha256_original=result["sha256_original"],
        threshold_k=3,
        total_n=5,
        encrypt_time_ms=round((time.perf_counter() - start_t) * 1000, 2),
        shares=share_items,
    )


@app.post("/api/v1/recover")
def recover_document(payload: RecoverRequest):
    start_t = time.perf_counter()
    valid_doc_id = validate_uuid(payload.doc_id)

    meta = db.get_document(valid_doc_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Dokumen dengan ID tersebut tidak ditemukan.")

    if len(payload.shares) < meta["threshold_k"]:
        raise HTTPException(
            status_code=400,
            detail=f"Minimal {meta['threshold_k']} share valid diperlukan untuk memulihkan dokumen (diterima {len(payload.shares)}).",
        )

    parsed_shares = []
    for s in payload.shares:
        if s.doc_id != valid_doc_id:
            raise HTTPException(status_code=400, detail=f"Share #{s.share_index} tidak sesuai dengan ID dokumen sasaran.")
        try:
            raw_val = bytes.fromhex(s.share_value_hex)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Format heksadesimal share #{s.share_index} tidak valid.") from exc
        if len(raw_val) != 32:
            raise HTTPException(status_code=400, detail=f"Panjang share #{s.share_index} tidak valid (harus 32 byte).")
        if not verify_sha256_constant_time(compute_sha256(raw_val), s.checksum_sha256):
            raise HTTPException(status_code=400, detail=f"Checksum share #{s.share_index} tidak cocok (share korup/dimodifikasi).")
        parsed_shares.append((s.share_index, raw_val))

    safe_ct_path = ensure_safe_storage_path(STORAGE_DIR, meta["ciphertext_path"])
    try:
        ciphertext_fd = os.open(safe_ct_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Berkas ciphertext (.enc) tidak ditemukan di repositori.") from exc
    except OSError as exc:
        raise HTTPException(status_code=422, detail="Berkas ciphertext tidak dapat dibuka dengan aman.") from exc
    with os.fdopen(ciphertext_fd, "rb") as encrypted_file:
        ciphertext_stat = os.fstat(encrypted_file.fileno())
        if not stat.S_ISREG(ciphertext_stat.st_mode):
            raise HTTPException(status_code=422, detail="Objek ciphertext bukan berkas reguler.")
        if ciphertext_stat.st_size != meta["ciphertext_size"] or ciphertext_stat.st_size > MAX_FILE_SIZE_BYTES:
            raise HTTPException(status_code=422, detail="Ukuran ciphertext tidak sesuai metadata atau batas sistem.")
        ciphertext = encrypted_file.read(MAX_FILE_SIZE_BYTES + 1)
        if len(ciphertext) != ciphertext_stat.st_size:
            raise HTTPException(status_code=422, detail="Ciphertext berubah saat dibaca; pemulihan dibatalkan.")

    try:
        nonce = bytes.fromhex(meta["nonce_hex"])
        auth_tag = bytes.fromhex(meta["auth_tag_hex"])
        if len(nonce) != 12 or len(auth_tag) != 16:
            raise ValueError("Panjang nonce atau authentication tag tidak valid.")
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Metadata kriptografi tidak valid; pemulihan dibatalkan.") from exc
    aad = f"{meta['doc_id']}:{meta['original_filename']}".encode("utf-8")

    try:
        plaintext = decrypt_document_aes_gcm(
            ciphertext=ciphertext,
            nonce=nonce,
            auth_tag=auth_tag,
            associated_data=aad,
            shares=parsed_shares,
            threshold=meta["threshold_k"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except InvalidTag as exc:
        raise HTTPException(
            status_code=422,
            detail="Verifikasi Authentication Tag AES-256-GCM gagal (InvalidTag): ciphertext/metadata telah dimodifikasi atau share tidak valid.",
        ) from exc

    sha256_recovered = compute_sha256(plaintext)
    sha256_match = verify_sha256_constant_time(sha256_recovered, meta["sha256_original"])
    if len(plaintext) != meta["file_size"] or not sha256_match:
        raise HTTPException(
            status_code=422,
            detail="Verifikasi integritas SHA-256 atau ukuran berkas gagal; plaintext tidak diberikan.",
        )
    elapsed_ms = round((time.perf_counter() - start_t) * 1000, 2)

    encoded_name = urllib.parse.quote(meta["original_filename"])
    return Response(
        content=plaintext,
        media_type="application/octet-stream",  # Paksa unduh (attachment), cegah eksekusi inline di browser
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
            "X-Auth-Tag-Verified": "true",
            "X-SHA256-Match": "true" if sha256_match else "false",
            "X-SHA256-Original": meta["sha256_original"],
            "X-SHA256-Recovered": sha256_recovered,
            "X-Process-Time-Ms": str(elapsed_ms),
        },
    )
