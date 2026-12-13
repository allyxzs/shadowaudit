from __future__ import annotations

import argparse
import json
import sys

from .analyzer import analyze


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="shadowaudit", description="Inspect commands without executing them.")
    sub = root.add_subparsers(dest="action", required=True)
    check = sub.add_parser("check", help="run deterministic static checks")
    check.add_argument("--workspace", help="declared workspace label; no files are accessed")
    check.add_argument("--stdin", action="store_true", help="read one command string from stdin")
    check.add_argument("--json", action="store_true", help="print the full structured audit record")
    check.add_argument("command", nargs=argparse.REMAINDER, help="command string after --")
    serve = sub.add_parser("serve", help="start the local review UI and HTTP API")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    return root


def main() -> None:
    args = parser().parse_args()
    if args.action == "serve":
        import os
        import uvicorn
        uvicorn.run("shadowaudit.main:app", host=args.host or os.getenv("HOST", "127.0.0.1"), port=args.port or int(os.getenv("PORT", "8787")), reload=False)
        return

    if args.stdin:
        command = sys.stdin.read(601).strip()
    else:
        command_parts = list(args.command)
        if command_parts and command_parts[0] == "--":
            command_parts = command_parts[1:]
        command = " ".join(command_parts).strip()
    result = analyze(command, args.workspace)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"{result['risk_label']} · risk {result['risk_score']}/100")
        for finding in result["findings"]:
            print(f"- {finding['severity'].upper()} / {finding['title']}: {finding['detail']}")
        print("Not executed by ShadowAudit.")
    raise SystemExit({"allow": 0, "review": 2, "block": 3}[result["verdict"]])


if __name__ == "__main__":
    main()
