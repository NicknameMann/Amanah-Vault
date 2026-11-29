"""
AMANAH Vault - Pydantic Models
"""

from typing import List
from pydantic import BaseModel, Field


class ShareItem(BaseModel):
    doc_id: str
    scheme: str = "Shamir-3-of-5"
    share_index: int = Field(..., ge=1, le=5)
    share_value_hex: str = Field(..., min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")
    checksum_sha256: str = Field(..., min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")


class EncryptResponse(BaseModel):
    doc_id: str
    original_filename: str
    mime_type: str
    file_size: int
    ciphertext_size: int
    nonce_hex: str
    auth_tag_hex: str
    sha256_original: str
    threshold_k: int
    total_n: int
    encrypt_time_ms: float = 0.0
    shares: List[ShareItem]


class RecoverRequest(BaseModel):
    doc_id: str
    shares: List[ShareItem] = Field(..., max_length=5)
