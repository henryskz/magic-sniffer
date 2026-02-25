from pathlib import Path
import json
from datetime import datetime,timezone,timedelta
from src.magic_sniffer.detect import load_magic_db, detect_file_type

def claimed_type_from_suffix(path:Path) ->str:
    """
    Get claimed type from file extension (suffix), e.g. ".jpg" -> "jpg".
    Returns "none" if the file has no suffix.
    """
    suf=path.suffix.lower() 
    if not suf:
        return "none"
    return suf.lstrip(".")
def status_from(claimed:str,deteted:str) ->str:
    """
    Rules:
    - detected == "unknown" -> unknown
    - claimed != detected -> suspicious
    - else -> ok
    """
    if deteted == "unknown":
        return "unknown"
    if claimed != deteted:
        return "suspicious"
    return "ok"
db=load_magic_db(Path("magic_db.json"))

sample_files=[Path("test.jpg"),
              Path("magic_db.json"),
             ]
results=[]

for p in sample_files:
    if not p.exists():
        print(f"[skip] not found: {p}")
        continue
    r=detect_file_type(p,db)
    claimed=claimed_type_from_suffix(p)
    status=status_from(claimed,r.detected_type)
    results.append({
        "path": str(p),
        "claimed_type": claimed,
        "detected_type": r.detected_type,
        "status": status,
        "matched_hex": r.matched_hex,
        "matched_offset": r.matched_offset,
    })
    tz=timezone(timedelta(hours=8))
    report = {
    "scanned_at": datetime.now(tz).isoformat(timespec="seconds"),
    "results": results,
    }
    Path("report.json").write_text(json.dumps(report, ensure_ascii=False,indent=2), encoding="utf-8")
    print("[ok] wrote report.json")
    print("FILE:",p)
    print("  path           =", str(p))        
    print("  claimed_type   =", claimed)   
    print("  detected_type  =", r.detected_type)
    print("  matched_hex    =", r.matched_hex)
    print("  matched_offset =", r.matched_offset)    
    print("  status         =", status)    
      
     