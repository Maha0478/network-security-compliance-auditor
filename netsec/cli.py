"""CLI: python -m netsec.cli CONFIG --vendor auto --format json."""
import argparse
import json
from pathlib import Path
import sys

from .audit import audit, MAX_BYTES
from .report import csv_bytes, pdf_bytes


def main(argv=None):
    p = argparse.ArgumentParser(description="Read-only offline configuration auditor.")
    p.add_argument("config", type=Path)
    p.add_argument("--vendor", choices=["auto","huawei","cisco"], default="auto")
    p.add_argument("--format", choices=["text","json","csv","pdf"], default="text")
    p.add_argument("--output", type=Path, help="Required for PDF; optional for other formats.")
    args=p.parse_args(argv)
    try:
        if args.config.stat().st_size > MAX_BYTES:
            raise ValueError("Configuration exceeds the 1 MB limit.")
        result=audit(args.config.read_text(encoding="utf-8-sig"),args.vendor)
        if args.format=="json":
            data=json.dumps(result,ensure_ascii=False,indent=2).encode()
        elif args.format=="csv":
            data=csv_bytes(result)
        elif args.format=="pdf":
            if not args.output:
                p.error("--output is required for PDF")
            data=pdf_bytes(result)
        else:
            score="N/A" if result["score"] is None else f"{result['score']:g}%"
            coverage="N/A" if result["coverage"] is None else f"{result['coverage']:g}%"
            lines=[f"NETSEC-DEMO | {result['vendor']} | pass rate: {score} | coverage: {coverage}",
                " ".join(f"{k}={v}" for k,v in result["counts"].items())]
            lines += [f"{f['id']:7} {f['status']:8} {f['severity']:6} {f['title']} -- {f['explanation']}" for f in result["findings"]]
            lines.append(result["scope"])
            data=("\n".join(lines)+"\n").encode()
        if args.output:
            if args.output.resolve()==args.config.resolve():
                raise ValueError("Refusing to overwrite input configuration.")
            args.output.write_bytes(data)
        else:
            sys.stdout.buffer.write(data)
        return 0
    except (OSError, UnicodeError, ValueError, RuntimeError) as e:
        print(f"Error: {e}",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
