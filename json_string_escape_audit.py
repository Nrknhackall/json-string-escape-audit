"""Audit JSON string literals for escapes and decoded control code points."""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path

STRING = re.compile(r'"(?:\\.|[^"\\])*"')
ESCAPE = re.compile(r'\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})')

def audit(text: str) -> dict[str, object]:
    try:
        json.loads(text)
    except json.JSONDecodeError as exc:
        return {"validJson": False, "error": {"message": exc.msg, "line": exc.lineno, "column": exc.colno}}
    findings = []
    for match in STRING.finditer(text):
        raw = match.group(0)
        line = text.count("\n", 0, match.start()) + 1
        column = match.start() - text.rfind("\n", 0, match.start())
        decoded = json.loads(raw)
        escapes = [m.group(0) for m in ESCAPE.finditer(raw)]
        controls = [f"U+{ord(ch):04X}" for ch in decoded if ord(ch) < 0x20 or 0x7F <= ord(ch) < 0xA0]
        if escapes or controls:
            findings.append({"line": line, "column": column, "raw": raw, "escapeCount": len(escapes), "escapes": escapes, "controlCodepoints": controls})
    return {"validJson": True, "stringCount": len(STRING.findall(text)), "findingCount": len(findings), "findings": findings}

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit JSON string escapes and invisible control characters.")
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    try: text = args.input.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    result = {"file": str(args.input), **audit(text)}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["validJson"] else 1

if __name__ == "__main__": raise SystemExit(main())
