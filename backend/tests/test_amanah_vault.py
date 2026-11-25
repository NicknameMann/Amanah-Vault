"""
AMANAH Vault - Automated Security, Cryptography & Web Hardening Test Suite
Mencakup UJI-01 s.d. UJI-09 + Pengujian Keamanan Web (OWASP).
"""

import asyncio
import os
import tempfile
import unittest
from itertools import combinations

import httpx
from fastapi.testclient import TestClient
from fastapi import FastAPI

_TMP_DIR = tempfile.mkdtemp(prefix="amanah_sec_test_")
os.environ["ENVIRONMENT"] = "development"
os.environ.pop("DATABASE_URL", None)
os.environ["AMANAH_STORAGE_DIR"] = os.path.join(_TMP_DIR, "ciphertext")
os.environ["AMANAH_DB_PATH"] = os.path.join(_TMP_DIR, "amanah_test.db")
os.environ["RATE_LIMIT_MAX_REQUESTS"] = "200"

from app.crypto_engine import (  # noqa: E402
    combine_shares,
    compute_sha256,
    split_secret,
)
from app.main import app, db  # noqa: E402
from app.security import ApiTokenMiddleware, SecurityHeadersMiddleware  # noqa: E402


class TestAmanahVaultSecurity(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_uji_01_05_08_lintas_format_dan_sha256(self):
        samples = [
            ("dokumen.pdf", b"%PDF-1.4\n%Mock PDF Content for AMANAH Vault\n%%EOF", "application/pdf"),
            ("laporan.docx", b"PK\x03\x04MockDOCXBinaryPayload123456", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ("keuangan.xlsx", b"PK\x03\x04MockXLSXSpreadsheetPayload999", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            ("catatan.txt", "Dokumen teks rahasia AMANAH Vault 2026".encode("utf-8"), "text/plain"),
            ("foto.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIFMockJPEGData\xff\xd9", "image/jpeg"),
            ("diagram.png", b"\x89PNG\r\n\x1a\nMockPNGImageBytes", "image/png"),
        ]
        for fname, content, mime in samples:
            with self.subTest(filename=fname):
                resp = self.client.post("/api/v1/encrypt", files={"file": (fname, content, mime)})
                self.assertEqual(resp.status_code, 200)
                data = resp.json()
                self.assertEqual(data["file_size"], len(content))
                self.assertEqual(data["ciphertext_size"], len(content))
                self.assertEqual(len(data["shares"]), 5)

                rec = self.client.post(
                    "/api/v1/recover",
                    json={"doc_id": data["doc_id"], "shares": data["shares"][:3]},
                )
                self.assertEqual(rec.status_code, 200)
                self.assertEqual(rec.headers["x-auth-tag-verified"], "true")
                self.assertEqual(rec.headers["x-sha256-match"], "true")
                self.assertEqual(rec.content, content)
                self.assertEqual(compute_sha256(rec.content), data["sha256_original"])

    def test_uji_02_variasi_jumlah_share_1_sampai_5(self):
        secret = os.urandom(32)
        shares = split_secret(secret, threshold=3, num_shares=5)
        for k in (1, 2):
            for comb in combinations(shares, k):
                with self.assertRaises(ValueError):
                    combine_shares(list(comb), threshold=3)
        for k in (3, 4, 5):
            for comb in combinations(shares, k):
                self.assertEqual(combine_shares(list(comb), threshold=3), secret)

    def test_uji_03_modifikasi_ciphertext(self):
        payload = b"Kontrak penting tidak boleh dimanipulasi"
        enc = self.client.post("/api/v1/encrypt", files={"file": ("kontrak.txt", payload, "text/plain")}).json()
        meta = db.get_document(enc["doc_id"])
        with open(meta["ciphertext_path"], "r+b") as f:
            raw = bytearray(f.read())
            raw[0] ^= 0x01
            f.seek(0)
            f.write(raw)
        rec = self.client.post("/api/v1/recover", json={"doc_id": enc["doc_id"], "shares": enc["shares"][:3]})
        self.assertEqual(rec.status_code, 422)
        self.assertIn("InvalidTag", rec.json()["detail"])

    def test_uji_04_modifikasi_auth_tag(self):
        payload = b"Dokumen uji integritas authentication tag"
        enc = self.client.post("/api/v1/encrypt", files={"file": ("tag_test.txt", payload, "text/plain")}).json()
        meta = db.get_document(enc["doc_id"])
        bad_tag = bytearray.fromhex(meta["auth_tag_hex"])
        bad_tag[0] ^= 0xFF
        with db._connect() as conn:
            conn.execute("UPDATE documents_metadata SET auth_tag_hex = ? WHERE doc_id = ?", (bad_tag.hex(), enc["doc_id"]))
            conn.commit()
        rec = self.client.post("/api/v1/recover", json={"doc_id": enc["doc_id"], "shares": enc["shares"][:3]})
        self.assertEqual(rec.status_code, 422)

    def test_uji_09_duplikasi_dan_share_korup(self):
        payload = b"Data uji validasi share duplikat dan korup"
        enc = self.client.post("/api/v1/encrypt", files={"file": ("dup.txt", payload, "text/plain")}).json()
        dup_shares = [enc["shares"][0], enc["shares"][0], enc["shares"][0]]
        self.assertEqual(self.client.post("/api/v1/recover", json={"doc_id": enc["doc_id"], "shares": dup_shares}).status_code, 400)

        corrupt = dict(enc["shares"][2])
        val = bytearray.fromhex(corrupt["share_value_hex"])
        val[0] ^= 0xAA
        corrupt["share_value_hex"] = val.hex()
        self.assertEqual(
            self.client.post("/api/v1/recover", json={"doc_id": enc["doc_id"], "shares": [enc["shares"][0], enc["shares"][1], corrupt]}).status_code,
            400,
        )

    def test_web_sec_01_owasp_security_headers(self):
        """WEB-SEC-01: Memastikan header keamanan OWASP dan Cache-Control: no-store aktif."""
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
        self.assertEqual(resp.headers.get("referrer-policy"), "no-referrer")
        self.assertIn("no-store", resp.headers.get("cache-control", ""))
        self.assertIn("frame-ancestors 'none'", resp.headers.get("content-security-policy", ""))

    def test_web_sec_02_magic_byte_spoofing_blocked(self):
        """WEB-SEC-02: Menolak berkas berbahaya/skrip yang menyamar dengan ekstensi .pdf atau .png."""
        fake_pdf = b"<script>alert('xss')</script>"
        resp = self.client.post("/api/v1/encrypt", files={"file": ("malware.pdf", fake_pdf, "application/pdf")})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("magic bytes", resp.json()["detail"].lower())

    def test_web_sec_03_path_traversal_uuid_and_filename_sanitization(self):
        """WEB-SEC-03: Menolak doc_id path traversal dan membersihkan karakter berbahaya pada nama file."""
        rec = self.client.post("/api/v1/recover", json={"doc_id": "../../etc/passwd", "shares": []})
        self.assertEqual(rec.status_code, 400)

        resp = self.client.post("/api/v1/encrypt", files={"file": ("../../evil\x00file.txt", b"Konten aman", "text/plain")})
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("..", resp.json()["original_filename"])
        self.assertNotIn("/", resp.json()["original_filename"])

    def test_web_sec_04_bad_metadata_never_releases_plaintext(self):
        payload = b"Plaintext harus ditolak jika digest metadata berubah."
        enc = self.client.post("/api/v1/encrypt", files={"file": ("integrity.txt", payload, "text/plain")}).json()
        with db._connect() as conn:
            conn.execute("UPDATE documents_metadata SET sha256_original = ? WHERE doc_id = ?", ("0" * 64, enc["doc_id"]))
        response = self.client.post("/api/v1/recover", json={"doc_id": enc["doc_id"], "shares": enc["shares"][:3]})
        self.assertEqual(response.status_code, 422)
        self.assertNotEqual(response.content, payload)

    def test_web_sec_05_api_token_required_when_enabled(self):
        protected = FastAPI()
        protected.add_middleware(ApiTokenMiddleware, token="t" * 40)
        protected.add_middleware(SecurityHeadersMiddleware)

        @protected.get("/api/private")
        def private_route():
            return {"ok": True}

        client = TestClient(protected)
        unauthorized = client.get("/api/private")
        self.assertEqual(unauthorized.status_code, 401)
        self.assertIn("no-store", unauthorized.headers.get("cache-control", ""))
        self.assertEqual(unauthorized.headers.get("x-frame-options"), "DENY")
        self.assertEqual(client.get("/api/private", headers={"Authorization": f"Bearer {'t' * 40}"}).status_code, 200)

    def test_web_sec_06_chunked_body_limit(self):
        async def exercise():
            async def oversized_chunks():
                for _ in range(4):
                    yield b"x" * 100_000

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                return await client.post(
                    "/api/v1/recover",
                    content=oversized_chunks(),
                    headers={"Content-Type": "application/json"},
                )

        response = asyncio.run(exercise())
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")


if __name__ == "__main__":
    unittest.main(verbosity=2)
