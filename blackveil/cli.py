"""CLI for offline event ingestion and cryptographic ledger verification."""
import argparse,json
from pathlib import Path
from .store import Store,verify_ledger

def main():
    p=argparse.ArgumentParser(prog="blackveil")
    sub=p.add_subparsers(dest="command",required=True)
    load=sub.add_parser("ingest"); load.add_argument("file"); load.add_argument("--db",default="blackveil.sqlite3")
    verify=sub.add_parser("verify"); verify.add_argument("file",nargs="?"); verify.add_argument("--db",default="blackveil.sqlite3"); verify.add_argument("--expected-head"); verify.add_argument("--expected-count",type=int)
    args=p.parse_args()
    try:
        if args.command=="ingest":
            path=Path(args.file)
            if path.stat().st_size>2*1024*1024: raise ValueError("file exceeds 2 MiB")
            rows=[json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            result=Store(args.db).ingest(rows)
        elif args.file:
            data=json.loads(Path(args.file).read_text())
            result=verify_ledger(data["ledger"])
        else: result=verify_ledger(Store(args.db).ledger())
        if args.command=="verify" and (args.expected_head is not None or args.expected_count is not None):
            checkpoint_match=(args.expected_head is None or result["head"]==args.expected_head) and (args.expected_count is None or result["count"]==args.expected_count)
            result["checkpoint_match"]=checkpoint_match
            result["valid"]=result["valid"] and checkpoint_match
        print(json.dumps(result,indent=2))
        return 0 if result.get("valid",True) else 1
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print(f"Error: {exc}")
        return 2
if __name__=="__main__": raise SystemExit(main())
