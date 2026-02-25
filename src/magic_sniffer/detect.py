from __future__ import annotations
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
@dataclass
class DetectionResult:
    path: str
    detected_type: str # e.g. "png", "pdf", "exe_pe", "unknown"
    matched_hex: Optional[str] # the signature hex string that matched
    matched_offset: Optional[int]
    
def _read_bytes(path: Path,max_bytes: int = 256) -> bytes:
    """
    Read first N bytes from file safely.
    """
    with path.open("rb") as f:
        return f.read(max_bytes)
    
def load_magic_db(db_path: Path) -> dict:
    """
    Load magic number database from JSON file.
    """
    with db_path.open("r",encoding="utf-8") as f:
        return json.load(f)
def detect_file_type(file_path: Path,magic_db: dict,read_len: int = 256) -> DetectionResult:
    """
    Detect real file type by comparing file header bytes with known magic signatures.
    Returns "unknown" if no match.
    """
    header = _read_bytes(file_path,max_bytes=read_len)
    for file_type, info in magic_db.items():
        for sig in info.get("signatures",[]):
            offset=int(sig.get("offset",0))
            hex_str=sig.get("hex","").strip().upper()
            if not hex_str:
                continue
            sig_bytes=bytes.fromhex(hex_str)
            end=offset+len(sig_bytes)
            if end<=len(header) and header[offset:end] == sig_bytes:
                return DetectionResult(
                    path=str(file_path),
                    detected_type=file_type,
                    matched_hex=hex_str,
                    matched_offset=offset,
                )
    return DetectionResult(
        path=str(file_path),
        detected_type="unknown",
        matched_hex=None,
        matched_offset=None,
    )
    
    