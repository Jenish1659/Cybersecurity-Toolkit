import hashlib
import os
from typing import Dict, Any, Optional, BinaryIO

CHUNK_SIZE = 65536  # 64 KB

def calculate_hashes_from_stream(stream: BinaryIO, expected_hash: Optional[str] = None) -> Dict[str, Any]:
    """
    Calculates MD5, SHA-1, SHA-256, and SHA-512 in a single stream pass.
    """
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    
    total_bytes = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        total_bytes += len(chunk)
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
        sha512.update(chunk)
        
    hashes = {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest()
    }
    
    # Format size nicely
    size_formatted = format_bytes(total_bytes)
    
    # Check verification if expected hash is provided
    match_status = None
    matched_algorithm = None
    if expected_hash and expected_hash.strip():
        clean_expected = expected_hash.strip().lower()
        for algo, val in hashes.items():
            if clean_expected == val:
                match_status = "MATCH"
                matched_algorithm = algo.upper()
                break
        if match_status is None:
            match_status = "MISMATCH"

    return {
        "file_size_bytes": total_bytes,
        "file_size_formatted": size_formatted,
        "hashes": hashes,
        "expected_hash": expected_hash.strip() if expected_hash else None,
        "match_status": match_status,
        "matched_algorithm": matched_algorithm,
        "integrity_status": "VERIFIED" if match_status == "MATCH" else ("TAMPERED / MISMATCH" if match_status == "MISMATCH" else "UNVERIFIED")
    }

def calculate_hashes_for_text(text: str, expected_hash: Optional[str] = None) -> Dict[str, Any]:
    """Calculates multiple hashes for direct string input."""
    raw_bytes = text.encode("utf-8")
    md5 = hashlib.md5(raw_bytes, usedforsecurity=False).hexdigest()
    sha1 = hashlib.sha1(raw_bytes, usedforsecurity=False).hexdigest()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    sha512 = hashlib.sha512(raw_bytes).hexdigest()
    
    hashes = {
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "sha512": sha512
    }
    
    match_status = None
    matched_algorithm = None
    if expected_hash and expected_hash.strip():
        clean_expected = expected_hash.strip().lower()
        for algo, val in hashes.items():
            if clean_expected == val:
                match_status = "MATCH"
                matched_algorithm = algo.upper()
                break
        if match_status is None:
            match_status = "MISMATCH"
            
    return {
        "input_length": len(text),
        "input_bytes": len(raw_bytes),
        "hashes": hashes,
        "expected_hash": expected_hash.strip() if expected_hash else None,
        "match_status": match_status,
        "matched_algorithm": matched_algorithm
    }

def format_bytes(size: int) -> str:
    """Formats byte count to human-readable string."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024.0:
            return f"{size:.2f} {unit}" if unit != "B" else f"{size} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"
