"""
Evaluasi Lengkap AMANAH Vault — 10 Payload Berukuran Berbeda (1 KB s.d. 50 MB).
Menguji:
1. Keutuhan 100% (Lossless): SHA-256 & byte-for-byte equality sebelum enkripsi vs sesudah dekripsi
2. Overhead Ukuran Berkas: 0 byte pada ciphertext (.enc) + 28 byte metadata (12 B nonce + 16 B tag)
3. Kinerja & Efisiensi: Waktu proses AES-256-GCM (enkripsi/dekripsi), Shamir 3-of-5 (split/combine), & peak memory
4. Integritas & Secret Sharing: Penolakan 1-bit tampering (InvalidTag, HTTP 422), penolakan <3 share (HTTP 400),
   serta uji seluruh 16 kombinasi kuorum valid (k=3,4,5) dan 15 kombinasi tidak valid (k=1,2).

Jalankan dari direktori backend:
    python tests/evaluasi_10_payload.py
"""

import csv
import math
import os
import sys
import tempfile
import time
import tracemalloc
from itertools import combinations
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="amanah_eval10_")
os.environ["ENVIRONMENT"] = "development"
os.environ.pop("DATABASE_URL", None)
os.environ["AMANAH_STORAGE_DIR"] = os.path.join(_TMP_DIR, "ciphertext")
os.environ["AMANAH_DB_PATH"] = os.path.join(_TMP_DIR, "amanah_eval10.db")
os.environ["RATE_LIMIT_MAX_REQUESTS"] = "1000"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402
from app.crypto_engine import (  # noqa: E402
    combine_shares,
    compute_sha256,
    decrypt_document_aes_gcm,
    encrypt_document_aes_gcm,
    split_secret,
)
from app.main import app, db  # noqa: E402


PAYLOAD_SPECS = [
    ("payload_01_1KB.txt", 1024, "text/plain"),
    ("payload_02_10KB.txt", 10 * 1024, "text/plain"),
    ("payload_03_50KB.docx", 50 * 1024, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ("payload_04_100KB.png", 100 * 1024, "image/png"),
    ("payload_05_500KB.jpg", 500 * 1024, "image/jpeg"),
    ("payload_06_1MB.pdf", 1024 * 1024, "application/pdf"),
    ("payload_07_5MB.xlsx", 5 * 1024 * 1024, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ("payload_08_10MB.pdf", 10 * 1024 * 1024, "application/pdf"),
    ("payload_09_25MB.png", 25 * 1024 * 1024, "image/png"),
    ("payload_10_50MB.pdf", 50 * 1024 * 1024, "application/pdf"),
]


def build_payload(filename: str, size_bytes: int) -> bytes:
    """Membuat payload uji berukuran tepat size_bytes dengan magic bytes valid."""
    ext = Path(filename).suffix.lower()
    if ext == ".txt":
        unit = b"AMANAH-VAULT-EVAL-2026-LOSSLESS-TEST-"
        reps = (size_bytes // len(unit)) + 1
        return (unit * reps)[:size_bytes]

    headers = {
        ".pdf": b"%PDF-1.4\n%AMANAH-EVAL\n",
        ".docx": b"PK\x03\x04AMANAH-DOCX-EVAL",
        ".xlsx": b"PK\x03\x04AMANAH-XLSX-EVAL",
        ".png": b"\x89PNG\r\n\x1a\nAMANAH-PNG",
        ".jpg": b"\xff\xd8\xff\xe0\x00\x10JFIF",
    }
    header = headers[ext]
    if size_bytes <= len(header):
        return header[:size_bytes]
    return header + os.urandom(size_bytes - len(header))


def format_size(size_bytes: int) -> str:
    if size_bytes < 1024 * 1024:
        return f"{size_bytes // 1024} KB"
    return f"{size_bytes // (1024 * 1024)} MB"


def generate_svg_chart(rows: list[dict], svg_path: Path) -> None:
    """Menghasilkan grafik SVG dua panel: kinerja AES-256-GCM (kiri) dan Shamir 3-of-5 (kanan)."""
    width, height = 1100, 440
    # Panel 1: AES Encrypt & Decrypt Time vs Payload Size
    p1_x, p1_y, p1_w, p1_h = 75, 65, 440, 290
    # Panel 2: Shamir Split & Combine Time per Payload
    p2_x, p2_y, p2_w, p2_h = 615, 65, 440, 290

    max_aes = max(max(r["aes_encrypt_ms"], r["aes_decrypt_ms"]) for r in rows) * 1.15
    max_shamir = max(max(max(r["shamir_split_ms"], r["shamir_combine_ms"]) for r in rows) * 1.35, 0.5)

    n = len(rows)

    def x_pos(px: float, pw: float, idx: int) -> float:
        return px + (idx / max(n - 1, 1)) * pw

    def y_pos(py: float, ph: float, val: float, max_val: float) -> float:
        return py + ph - (val / max_val) * ph

    enc_pts = " ".join(f"{x_pos(p1_x, p1_w, i):.1f},{y_pos(p1_y, p1_h, r['aes_encrypt_ms'], max_aes):.1f}" for i, r in enumerate(rows))
    dec_pts = " ".join(f"{x_pos(p1_x, p1_w, i):.1f},{y_pos(p1_y, p1_h, r['aes_decrypt_ms'], max_aes):.1f}" for i, r in enumerate(rows))

    split_pts = " ".join(f"{x_pos(p2_x, p2_w, i):.1f},{y_pos(p2_y, p2_h, r['shamir_split_ms'], max_shamir):.1f}" for i, r in enumerate(rows))
    comb_pts = " ".join(f"{x_pos(p2_x, p2_w, i):.1f},{y_pos(p2_y, p2_h, r['shamir_combine_ms'], max_shamir):.1f}" for i, r in enumerate(rows))

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" style="font-family: system-ui, -apple-system, sans-serif; background:#ffffff;">',
        '<text x="550" y="28" text-anchor="middle" font-size="16" font-weight="700" fill="#153f37">Evaluasi Kinerja AMANAH Vault — 10 Payload (1 KB s.d. 50 MB)</text>',
        # Panel 1 header & box
        f'<text x="{p1_x + p1_w/2}" y="52" text-anchor="middle" font-size="13" font-weight="600" fill="#1b2928">AES-256-GCM: Waktu Enkripsi &amp; Dekripsi (ms)</text>',
        f'<rect x="{p1_x}" y="{p1_y}" width="{p1_w}" height="{p1_h}" fill="#fafcfa" stroke="#d9e2dc" stroke-width="1"/>',
        # Panel 2 header & box
        f'<text x="{p2_x + p2_w/2}" y="52" text-anchor="middle" font-size="13" font-weight="600" fill="#1b2928">Shamir 3-of-5: Waktu Split &amp; Combine Kunci 32-Byte (ms)</text>',
        f'<rect x="{p2_x}" y="{p2_y}" width="{p2_w}" height="{p2_h}" fill="#fafcfa" stroke="#d9e2dc" stroke-width="1"/>',
    ]

    # Gridlines & Y labels
    for step in range(5):
        frac = step / 4
        y1 = p1_y + p1_h - frac * p1_h
        v1 = frac * max_aes
        lines.append(f'<line x1="{p1_x}" y1="{y1:.1f}" x2="{p1_x+p1_w}" y2="{y1:.1f}" stroke="#ebf0ec" stroke-width="1"/>')
        lines.append(f'<text x="{p1_x-8}" y="{y1+4:.1f}" text-anchor="end" font-size="10" fill="#5e6e66">{v1:.0f}</text>')

        y2 = p2_y + p2_h - frac * p2_h
        v2 = frac * max_shamir
        lines.append(f'<line x1="{p2_x}" y1="{y2:.1f}" x2="{p2_x+p2_w}" y2="{y2:.1f}" stroke="#ebf0ec" stroke-width="1"/>')
        lines.append(f'<text x="{p2_x-8}" y="{y2+4:.1f}" text-anchor="end" font-size="10" fill="#5e6e66">{v2:.2f}</text>')

    # X labels
    for i, r in enumerate(rows):
        xp1 = x_pos(p1_x, p1_w, i)
        xp2 = x_pos(p2_x, p2_w, i)
        lbl = r["size_label"]
        lines.append(f'<text x="{xp1:.1f}" y="{p1_y+p1_h+18}" text-anchor="middle" font-size="9" fill="#4f5f57">{lbl}</text>')
        lines.append(f'<text x="{xp2:.1f}" y="{p2_y+p2_h+18}" text-anchor="middle" font-size="9" fill="#4f5f57">{lbl}</text>')

    # Polylines
    lines.append(f'<polyline fill="none" stroke="#155c4b" stroke-width="2.5" points="{enc_pts}"/>')
    lines.append(f'<polyline fill="none" stroke="#3aa17e" stroke-width="2.5" stroke-dasharray="6,3" points="{dec_pts}"/>')
    lines.append(f'<polyline fill="none" stroke="#1d4ed8" stroke-width="2.5" points="{split_pts}"/>')
    lines.append(f'<polyline fill="none" stroke="#d97706" stroke-width="2.5" stroke-dasharray="6,3" points="{comb_pts}"/>')

    # Points
    for i, r in enumerate(rows):
        lines.append(f'<circle cx="{x_pos(p1_x, p1_w, i):.1f}" cy="{y_pos(p1_y, p1_h, r["aes_encrypt_ms"], max_aes):.1f}" r="3.5" fill="#155c4b"/>')
        lines.append(f'<circle cx="{x_pos(p1_x, p1_w, i):.1f}" cy="{y_pos(p1_y, p1_h, r["aes_decrypt_ms"], max_aes):.1f}" r="3.5" fill="#3aa17e"/>')
        lines.append(f'<circle cx="{x_pos(p2_x, p2_w, i):.1f}" cy="{y_pos(p2_y, p2_h, r["shamir_split_ms"], max_shamir):.1f}" r="3.5" fill="#1d4ed8"/>')
        lines.append(f'<circle cx="{x_pos(p2_x, p2_w, i):.1f}" cy="{y_pos(p2_y, p2_h, r["shamir_combine_ms"], max_shamir):.1f}" r="3.5" fill="#d97706"/>')

    # Legends
    lines.extend([
        f'<rect x="{p1_x+12}" y="{p1_y+12}" width="160" height="46" rx="5" fill="#ffffff" stroke="#dce5df"/>',
        f'<line x1="{p1_x+22}" y1="{p1_y+28}" x2="{p1_x+44}" y2="{p1_y+28}" stroke="#155c4b" stroke-width="2.5"/>',
        f'<text x="{p1_x+52}" y="{p1_y+32}" font-size="11" fill="#1b2928">Encrypt AES-256-GCM</text>',
        f'<line x1="{p1_x+22}" y1="{p1_y+46}" x2="{p1_x+44}" y2="{p1_y+46}" stroke="#3aa17e" stroke-width="2.5" stroke-dasharray="6,3"/>',
        f'<text x="{p1_x+52}" y="{p1_y+50}" font-size="11" fill="#1b2928">Decrypt AES-256-GCM</text>',

        f'<rect x="{p2_x+12}" y="{p2_y+12}" width="165" height="46" rx="5" fill="#ffffff" stroke="#dce5df"/>',
        f'<line x1="{p2_x+22}" y1="{p2_y+28}" x2="{p2_x+44}" y2="{p2_y+28}" stroke="#1d4ed8" stroke-width="2.5"/>',
        f'<text x="{p2_x+52}" y="{p2_y+32}" font-size="11" fill="#1b2928">Shamir Split (3-of-5)</text>',
        f'<line x1="{p2_x+22}" y1="{p2_y+46}" x2="{p2_x+44}" y2="{p2_y+46}" stroke="#d97706" stroke-width="2.5" stroke-dasharray="6,3"/>',
        f'<text x="{p2_x+52}" y="{p2_y+50}" font-size="11" fill="#1b2928">Shamir Combine (3-of-5)</text>',
        '</svg>',
    ])
    svg_path.write_text("\n".join(lines), encoding="utf-8")


def run_evaluation():
    client = TestClient(app)
    rows = []

    for idx, (filename, size_bytes, mime) in enumerate(PAYLOAD_SPECS, start=1):
        plaintext = build_payload(filename, size_bytes)
        original_sha256 = compute_sha256(plaintext)

        # 1. Pure Crypto Engine timing + peak memory
        tracemalloc.start()
        t0 = time.perf_counter()
        pure_enc = encrypt_document_aes_gcm(plaintext, b"eval-aad", threshold=3, num_shares=5)
        aes_encrypt_ms = (time.perf_counter() - t0) * 1000

        t1 = time.perf_counter()
        pure_dec = decrypt_document_aes_gcm(
            pure_enc["ciphertext"], pure_enc["nonce"], pure_enc["auth_tag"], b"eval-aad", pure_enc["shares"][:3]
        )
        aes_decrypt_ms = (time.perf_counter() - t1) * 1000
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert pure_dec == plaintext, f"Pure decrypt mismatch pada {filename}"

        # 2. Shamir 3-of-5 timing & full key recovery test (all 16 valid & 15 invalid combinations)
        test_key = os.urandom(32)
        ts0 = time.perf_counter()
        test_shares = split_secret(test_key, threshold=3, num_shares=5)
        shamir_split_ms = (time.perf_counter() - ts0) * 1000

        tc0 = time.perf_counter()
        recovered_key = combine_shares(test_shares[:3], threshold=3)
        shamir_combine_ms = (time.perf_counter() - tc0) * 1000
        assert recovered_key == test_key

        valid_combos_ok = 0
        for k in (3, 4, 5):
            for comb in combinations(test_shares, k):
                if combine_shares(list(comb), threshold=3) == test_key:
                    valid_combos_ok += 1

        invalid_combos_rejected = 0
        for k in (1, 2):
            for comb in combinations(test_shares, k):
                try:
                    combine_shares(list(comb), threshold=3)
                except ValueError:
                    invalid_combos_rejected += 1

        # 3. End-to-End API Encrypt -> Recover -> Integrity Checks
        ta0 = time.perf_counter()
        enc_resp = client.post("/api/v1/encrypt", files={"file": (filename, plaintext, mime)})
        api_encrypt_ms = (time.perf_counter() - ta0) * 1000
        assert enc_resp.status_code == 200, enc_resp.text
        enc_data = enc_resp.json()

        ta1 = time.perf_counter()
        rec_resp = client.post("/api/v1/recover", json={"doc_id": enc_data["doc_id"], "shares": enc_data["shares"][:3]})
        api_recover_ms = (time.perf_counter() - ta1) * 1000
        assert rec_resp.status_code == 200, rec_resp.text

        recovered_bytes = rec_resp.content
        recovered_sha256 = compute_sha256(recovered_bytes)
        lossless_match = (recovered_bytes == plaintext) and (recovered_sha256 == original_sha256)

        # 4. Uji <3 share (2 share) ditolak HTTP 400
        under_quorum = client.post("/api/v1/recover", json={"doc_id": enc_data["doc_id"], "shares": enc_data["shares"][:2]})
        under_quorum_rejected = under_quorum.status_code == 400

        # 5. Uji tampering 1 bit pada .enc ditolak HTTP 422 (InvalidTag)
        meta = db.get_document(enc_data["doc_id"])
        with open(meta["ciphertext_path"], "r+b") as f:
            b0 = f.read(1)
            f.seek(0)
            f.write(bytes([b0[0] ^ 0x01]))
        tamper_resp = client.post("/api/v1/recover", json={"doc_id": enc_data["doc_id"], "shares": enc_data["shares"][:3]})
        tamper_rejected = tamper_resp.status_code == 422 and "InvalidTag" in tamper_resp.json().get("detail", "")

        # Pulihkan bit yang diubah
        with open(meta["ciphertext_path"], "r+b") as f:
            b0 = f.read(1)
            f.seek(0)
            f.write(bytes([b0[0] ^ 0x01]))

        rows.append({
            "no": idx,
            "filename": filename,
            "size_label": format_size(size_bytes),
            "original_size_bytes": len(plaintext),
            "ciphertext_size_bytes": enc_data["ciphertext_size"],
            "ciphertext_overhead_bytes": enc_data["ciphertext_size"] - len(plaintext),
            "crypto_metadata_bytes": (len(enc_data["nonce_hex"]) + len(enc_data["auth_tag_hex"])) // 2,
            "sha256_match": lossless_match,
            "aes_encrypt_ms": round(aes_encrypt_ms, 3),
            "aes_decrypt_ms": round(aes_decrypt_ms, 3),
            "api_encrypt_ms": round(api_encrypt_ms, 3),
            "api_recover_ms": round(api_recover_ms, 3),
            "shamir_split_ms": round(shamir_split_ms, 3),
            "shamir_combine_ms": round(shamir_combine_ms, 3),
            "peak_memory_mb": round(peak_bytes / (1024 * 1024), 2),
            "valid_key_combos_16": valid_combos_ok,
            "invalid_key_combos_rejected_15": invalid_combos_rejected,
            "under_quorum_2_share_rejected": under_quorum_rejected,
            "tamper_1bit_invalidtag_rejected": tamper_rejected,
        })

    out_dir = Path(__file__).resolve().parent
    csv_path = out_dir / "hasil_evaluasi_10_payload.csv"
    svg_path = out_dir / "grafik_evaluasi_10_payload.svg"

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    generate_svg_chart(rows, svg_path)

    print(f"CSV tersimpan : {csv_path}")
    print(f"Grafik SVG    : {svg_path}")
    print("-" * 105)
    print(f"{'No':<3} {'Berkas':<22} {'Ukuran':<7} {'Overhead':<9} {'SHA256':<7} {'Enc(ms)':<9} {'Dec(ms)':<9} {'Split':<7} {'Comb':<7} {'RAM(MB)':<8} {'Tamper':<7}")
    print("-" * 105)
    for r in rows:
        print(
            f"{r['no']:<3} {r['filename']:<22} {r['size_label']:<7} "
            f"{r['ciphertext_overhead_bytes']}B+{r['crypto_metadata_bytes']}B  "
            f"{'OK' if r['sha256_match'] else 'FAIL':<7} "
            f"{r['aes_encrypt_ms']:<9.3f} {r['aes_decrypt_ms']:<9.3f} "
            f"{r['shamir_split_ms']:<7.3f} {r['shamir_combine_ms']:<7.3f} "
            f"{r['peak_memory_mb']:<8.2f} "
            f"{'OK' if r['tamper_1bit_invalidtag_rejected'] else 'FAIL':<7}"
        )


if __name__ == "__main__":
    run_evaluation()
