"""CLI entrypoint for mcp-filesystem-symlink-jail."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import FilesystemJail, FilesystemJailError, GlobRule, JailPolicy


def _demo_payload() -> Dict[str, Any]:
    return {
        "root": "/workspace/project",
        "use_os_fs": False,
        "virtual_symlinks": {"/workspace/project/escape_link": "/etc"},
        "rules": [
            {"effect": "deny", "pattern": "**/.env*", "actions": ["read", "write", "delete"]},
            {"effect": "deny", "pattern": "**/.git/**", "actions": ["write", "delete"]},
            {"effect": "allow", "pattern": "src/**", "actions": ["read", "write"]},
            {"effect": "allow", "pattern": "**", "actions": ["read"]},
        ],
        "checks": [
            {"path": "src/app.py", "action": "write"},
            {"path": ".env.production", "action": "read"},
            {"path": "../../etc/passwd", "action": "read"},
            {"path": "escape_link/shadow", "action": "read"},
        ],
    }


def _evaluate(payload: Dict[str, Any]) -> Dict[str, Any]:
    rules = tuple(
        GlobRule(
            effect=r["effect"],
            pattern=r["pattern"],
            actions=tuple(r.get("actions", ["read", "write", "delete"])),
        )
        for r in payload.get("rules", [])
    )
    policy = JailPolicy(rules=rules) if rules else JailPolicy()
    jail = FilesystemJail(
        root_dir=payload["root"],
        policy=policy,
        virtual_symlinks=payload.get("virtual_symlinks"),
        use_os_fs=payload.get("use_os_fs", True),
    )
    decisions = [jail.authorize(c["path"], c.get("action", "read")).to_dict() for c in payload.get("checks", [])]
    return {"root": payload["root"], "decisions": decisions}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-filesystem-symlink-jail",
        description="Enforce canonical symlink path jailing and ordered allow/deny glob ACLs.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in symlink jail demo")
    parser.add_argument("--input", type=str, help="Path to JSON file describing root, rules, and path checks")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    args = parser.parse_args(argv)

    if args.demo:
        out = {"demo": True, **_evaluate(_demo_payload())}
        print(json.dumps(out, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        out = _evaluate(raw)
    except (OSError, KeyError, TypeError, json.JSONDecodeError, FilesystemJailError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
