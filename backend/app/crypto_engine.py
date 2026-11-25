"""
AMANAH Vault - Core Cryptography Engine (Hardened)
- AES-256-GCM (AEAD) via pyca/cryptography
- Shamir Secret Sharing over GF(2^8) (AES Rijndael field, 0x11B) for 32-byte (256-bit) keys
- SHA-256 end-to-end file integrity verification with constant-time comparison
- Explicit key buffer zeroization in memory after operations
"""

import hashlib
import hmac
import os
from typing import List, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf256_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x_times_2 = (x << 1) ^ (0x11B if (x & 0x80) else 0)
        x = x_times_2 ^ x
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf256_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("Pembagian dengan nol pada medan GF(2^8) tidak terdefinisi.")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval_poly(coeffs: List[int], x: int) -> int:
    result = 0
    for coeff in reversed(coeffs):
        result = _gf_mul(result, x) ^ coeff
    return result


def _zeroize(buf: bytearray) -> None:
    """Menimpa seluruh byte buffer sensitif di memori dengan nol."""
    for i in range(len(buf)):
        buf[i] = 0


def split_secret(secret: bytes, threshold: int = 3, num_shares: int = 5) -> List[Tuple[int, bytes]]:
    if not (1 <= threshold <= num_shares <= 255):
        raise ValueError("Parameter harus memenuhi 1 <= threshold <= num_shares <= 255.")
    if len(secret) == 0:
        raise ValueError("Rahasia tidak boleh kosong.")

    share_buffers = [bytearray(len(secret)) for _ in range(num_shares)]

    for byte_idx, secret_byte in enumerate(secret):
        coeffs = [secret_byte] + list(os.urandom(threshold - 1))
        for share_idx in range(num_shares):
            x = share_idx + 1
            share_buffers[share_idx][byte_idx] = _eval_poly(coeffs, x)

    return [(i + 1, bytes(buf)) for i, buf in enumerate(share_buffers)]


def _combine_shares_buffer(shares: List[Tuple[int, bytes]], threshold: int = 3) -> bytearray:
    if not (1 <= threshold <= 255):
        raise ValueError("Threshold harus berada pada rentang 1..255.")
    if len(shares) < threshold:
        raise ValueError(f"Jumlah share tidak mencukupi: dibutuhkan minimal {threshold} share, diterima {len(shares)}.")
    if len(shares) > 255:
        raise ValueError("Jumlah share tidak boleh melebihi 255.")

    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Terdeteksi indeks share duplikat. Setiap share harus memiliki indeks unik.")
    for x in xs:
        if not (1 <= x <= 255):
            raise ValueError(f"Indeks share tidak valid: {x}. Harus berada pada rentang 1..255.")

    secret_len = len(shares[0][1])
    if secret_len == 0 or any(len(s[1]) != secret_len for s in shares):
        raise ValueError("Panjang byte seluruh share harus seragam dan tidak kosong.")

    active_shares = shares[:threshold]
    active_xs = [s[0] for s in active_shares]
    recovered = bytearray(secret_len)

    lagrange_coeffs = []
    for j, xj in enumerate(active_xs):
        num = 1
        den = 1
        for m, xm in enumerate(active_xs):
            if m != j:
                num = _gf_mul(num, xm)
                den = _gf_mul(den, xm ^ xj)
        lagrange_coeffs.append(_gf_div(num, den))

    for byte_idx in range(secret_len):
        val = 0
        for j, (_, y_bytes) in enumerate(active_shares):
            val ^= _gf_mul(y_bytes[byte_idx], lagrange_coeffs[j])
        recovered[byte_idx] = val

    return recovered


def combine_shares(shares: List[Tuple[int, bytes]], threshold: int = 3) -> bytes:
    """Reconstruct a secret for callers; wipe the mutable interpolation buffer."""
    recovered = _combine_shares_buffer(shares, threshold)
    try:
        return bytes(recovered)
    finally:
        _zeroize(recovered)


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_sha256_constant_time(digest_a: str, digest_b: str) -> bool:
    """Perbandingan hash waktu-konstan untuk mencegah timing side-channel."""
    try:
        if len(digest_a) != 64 or len(digest_b) != 64:
            return False
        return hmac.compare_digest(digest_a.encode("ascii"), digest_b.encode("ascii"))
    except (AttributeError, UnicodeEncodeError):
        return False


def encrypt_document_aes_gcm(
    plaintext: bytes,
    associated_data: bytes,
    threshold: int = 3,
    num_shares: int = 5,
) -> dict:
    key_buf = bytearray(AESGCM.generate_key(bit_length=256))
    try:
        nonce = os.urandom(12)
        aesgcm = AESGCM(key_buf)
        ct_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data)
        del aesgcm
        ciphertext = ct_with_tag[:-16]
        auth_tag = ct_with_tag[-16:]
        shares = split_secret(key_buf, threshold=threshold, num_shares=num_shares)
        sha256_original = compute_sha256(plaintext)
    finally:
        _zeroize(key_buf)

    return {
        "ciphertext": ciphertext,
        "nonce": nonce,
        "auth_tag": auth_tag,
        "sha256_original": sha256_original,
        "shares": shares,
    }


def decrypt_document_aes_gcm(
    ciphertext: bytes,
    nonce: bytes,
    auth_tag: bytes,
    associated_data: bytes,
    shares: List[Tuple[int, bytes]],
    threshold: int = 3,
) -> bytes:
    key_buf = _combine_shares_buffer(shares, threshold=threshold)
    try:
        aesgcm = AESGCM(key_buf)
        ct_with_tag = ciphertext + auth_tag
        plaintext = aesgcm.decrypt(nonce, ct_with_tag, associated_data)
    finally:
        if "aesgcm" in locals():
            del aesgcm
        _zeroize(key_buf)
    return plaintext
