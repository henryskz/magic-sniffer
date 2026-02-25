from __future__ import annotations
import argparse
from pathlib import Path
import sys
from .report import scan,write_report

def build_parser() -> argparse.ArgumentParser:
    parser=argparse.ArgumentParser(
       prog="magic-sniffer",
       description="Detect real file types via magic numbers and generate a JSON report.", 
    )
    sub=parser.add_subparsers(dest="command",required=True)
    p_scan=sub.add_parser("scan",help="Scan a file or directory and write a JSON report.")
    p_scan.add_argument("target",help="Target file or directory to scan.")
    p_scan.add_argument(
        "--db",
        default="magic_db.json",
        help="Path to magic number database JSON (default: magic_db.json).",
    )
    p_scan.add_argument(
        "--out",
        default="report.json",
        help="Output report path (default: report.json).",
    )
    return parser
def main(argv:list[str] | None=None) ->int:
    parser=build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        target=Path(args.target)
        db_path=Path(args.db)
        out_path=Path(args.out)
        if not target.exists():
            print(f"[error] target not found: {target}", file=sys.stderr)
            return 2
        if not db_path.exists():
            print(f"[error] db not found: {db_path}", file=sys.stderr)
            return 2
        report=scan(target,db_path=db_path)
        write_report(report,out_path=out_path)
        results=report.get("results",[])
        total=len(results)
        counts = {"ok": 0, "suspicious": 0, "unknown": 0}
        for item in results:
            s=item.get("status","unknown")
            counts[s]=counts.get(s,0)+1
        print(f"[ok] wrote {out_path}")
        print(f"[summary] total={total} ok={counts.get('ok',0)} suspicious={counts.get('suspicious',0)} unknown={counts.get('unknown',0)}")
        # Print suspicious items (if any)
        if counts.get("suspicious",0) > 0:
            print("[suspicious]")
            for item in results:
                if item.get("status") == "suspicious":
                    path = item.get("path")
                    claimed = item.get("claimed_type")
                    detected = item.get("detected_type")
                    print(f"  - {path}  claimed={claimed}  detected={detected}")
        return 0
        # Should not reach here because subparser is required
    return 1

if __name__ == "__main__":
    raise SystemExit(main())



    
    
    