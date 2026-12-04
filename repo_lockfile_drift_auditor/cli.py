"""CLI for Repo Lockfile Drift Auditor."""
import argparse
import json
from pathlib import Path
from typing import List, Optional
from .core import LockfileDriftAuditor, SpecSyntaxError


_SAMPLE_MANIFEST = "requests>=2.31.0\npyyaml>=6.0\n"
_SAMPLE_LOCK = "requests==2.32.3\npyyaml==6.0.1\nurllib3==2.2.2\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Python dependency manifests against lockfiles")
    parser.add_argument("--manifest", help="Path to requirements.txt or pyproject.toml")
    parser.add_argument("--lockfile", help="Path to pinned lockfile")
    parser.add_argument("--format", choices=["requirements", "pyproject"], default="requirements")
    args = parser.parse_args(argv)

    try:
        if args.manifest and args.lockfile:
            m_text = Path(args.manifest).read_text(encoding="utf-8")
            l_text = Path(args.lockfile).read_text(encoding="utf-8")
            fmt = "pyproject" if args.manifest.endswith(".toml") else args.format
        elif args.manifest or args.lockfile:
            raise SpecSyntaxError("Both --manifest and --lockfile must be provided together")
        else:
            m_text, l_text, fmt = _SAMPLE_MANIFEST, _SAMPLE_LOCK, "requirements"

        report = LockfileDriftAuditor().audit_texts(m_text, l_text, manifest_format=fmt)
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.passed else 1
    except (SpecSyntaxError, OSError) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
