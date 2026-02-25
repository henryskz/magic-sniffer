from __future__ import annotations
from pathlib import Path
import json
from datetime import datetime,timezone,timedelta
from typing import Iterable
from .detect import load_magic_db,detect_file_type

def claimed_type_from_suffix(path:Path) -> str:
    suf=path.suffix.lower()
    if not suf:
        return "none"
    return suf.lstrip(".")
def status_from(claimed:str,detected:str) ->str:
    if detected == "unknown":
        return "unknown"
    if claimed != detected:
        return "suspicious"
    return "ok"
def iter_files(target:Path) ->Iterable[Path]:
    """
    Yield files from a target path.
    - If target is a file: yield itself.
    - If target is a directory: yield all files under it recursively.
    """
    if target.is_file():
        yield target
        
        return 
    if target.is_dir():
        for p in target.rglob("*"):
            if p.is_file():
                yield p
        return
# If path doesn't exist or is special, yield nothing
    return
def scan(target: Path,db_path :Path=Path("magic_db.json")) -> dict:
    db=load_magic_db(db_path)
    results=[]
    for p in iter_files(target):
        r=detect_file_type(p,db)
        claimed=claimed_type_from_suffix(p)
        status=status_from(claimed,r.detected_type)
        results.append({
            "path":str(p),
            "claimed_type":claimed,
            "detected_type": r.detected_type,
            "status": status,
            "matched_hex": r.matched_hex,
            "matched_offset": r.matched_offset,  
        }
        )
    tz=timezone(timedelta(hours=8))
    return {
        "scanned_at": datetime.now(tz).isoformat(timespec="seconds"),
        "target": str(target),
        "results": results,
    }

def write_report(report:dict,out_path:Path=Path("report.json")) -> None:
    out_path.write_text(
        json.dumps(report,ensure_ascii=False,indent=2),
        encoding="utf-8",
    )
    
    
    