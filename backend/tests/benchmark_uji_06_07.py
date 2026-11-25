"""Benchmark UJI-06 and UJI-07. Run from backend: python3 tests/benchmark_uji_06_07.py"""
import argparse
import csv
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.crypto_engine import combine_shares, decrypt_document_aes_gcm, encrypt_document_aes_gcm, split_secret


def timed(call):
    start = time.perf_counter()
    result = call()
    return result, (time.perf_counter() - start) * 1000


def run(output: Path, iterations: int = 100):
    rows = []
    aad = b"amanah-vault-benchmark"
    for size in (100 * 1024, 1024 * 1024, 10 * 1024 * 1024, 50 * 1024 * 1024):
        data = os.urandom(size)
        encrypted, enc_ms = timed(lambda: encrypt_document_aes_gcm(data, aad))
        recovered, dec_ms = timed(lambda: decrypt_document_aes_gcm(
            encrypted["ciphertext"], encrypted["nonce"], encrypted["auth_tag"], aad,
            encrypted["shares"][:3],
        ))
        if recovered != data:
            raise RuntimeError(f"Dekripsi UJI-06 gagal untuk ukuran {size} byte")
        rows.append({"test_id": "UJI-06", "operation": "encrypt", "size_bytes": size,
                     "iterations": 1, "elapsed_ms": round(enc_ms, 3), "average_ms": round(enc_ms, 3)})
        rows.append({"test_id": "UJI-06", "operation": "decrypt", "size_bytes": size,
                     "iterations": 1, "elapsed_ms": round(dec_ms, 3), "average_ms": round(dec_ms, 3)})

    secret = os.urandom(32)
    split_total = combine_total = 0.0
    shares = None
    for _ in range(iterations):
        shares, elapsed = timed(lambda: split_secret(secret, 3, 5))
        split_total += elapsed
        _, elapsed = timed(lambda: combine_shares(shares[:3], 3))
        combine_total += elapsed
    rows.append({"test_id": "UJI-07", "operation": "split", "size_bytes": 32,
                 "iterations": iterations, "elapsed_ms": round(split_total, 3), "average_ms": round(split_total / iterations, 3)})
    rows.append({"test_id": "UJI-07", "operation": "combine", "size_bytes": 32,
                 "iterations": iterations, "elapsed_ms": round(combine_total, 3), "average_ms": round(combine_total / iterations, 3)})

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=("test_id", "operation", "size_bytes", "iterations", "elapsed_ms", "average_ms"))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Benchmark tersimpan: {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("hasil_benchmark_uji_06_07.csv"))
    parser.add_argument("--iterations", type=int, default=100)
    args = parser.parse_args()
    run(args.output, args.iterations)
