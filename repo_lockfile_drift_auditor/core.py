"""Core manifest parser, PEP 503 normalizer, and lockfile drift auditor."""
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


_PEP503_RE = re.compile(r"[-_.]+")
_SPEC_LINE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[(?P<extras>[^\]]+)\])?\s*(?P<constraints>.*)$"
)
_CLAUSE_RE = re.compile(r"(==|!=|>=|<=|~=|===|>|<)\s*([A-Za-z0-9.*+!-]+)")
_TOML_DEPS_START_RE = re.compile(r"\bdependencies\s*=\s*\[")
_QUOTED_STR_RE = re.compile(r'["\']([^"\']+)["\']')


class SpecSyntaxError(ValueError):
    """Raised when a manifest or lockfile entry cannot be parsed."""


@dataclass
class DependencySpec:
    raw_name: str
    normalized_name: str
    clauses: List[Tuple[str, str]] = field(default_factory=list)
    line: int = 1

    @property
    def is_pinned(self) -> bool:
        return any(op in ("==", "===") and "*" not in ver for op, ver in self.clauses)

    @property
    def has_constraints(self) -> bool:
        return len(self.clauses) > 0


@dataclass
class DriftFinding:
    kind: str  # duplicate_spec, unpinned_manifest, unpinned_lock, missing_from_lock, version_conflict
    severity: str  # error, warning
    package: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "package": self.package,
            "detail": self.detail,
        }


@dataclass
class AuditReport:
    passed: bool
    manifest_count: int
    lock_count: int
    findings: List[DriftFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "passed": self.passed,
            "manifest_count": self.manifest_count,
            "lock_count": self.lock_count,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def normalize_pkg_name(name: str) -> str:
    return _PEP503_RE.sub("-", name).lower()


def _parse_version_tuple(ver: str) -> Tuple[Tuple[int, int, str], ...]:
    parts: List[Tuple[int, int, str]] = []
    for seg in re.split(r"[.+_-]", ver.strip()):
        if not seg:
            continue
        m = re.match(r"^(\d+)(.*)$", seg)
        if m:
            parts.append((1, int(m.group(1)), m.group(2)))
        else:
            parts.append((0, 0, seg))
    return tuple(parts)


def _compare_versions(lhs: str, rhs: str) -> int:
    lt = _parse_version_tuple(lhs)
    rt = _parse_version_tuple(rhs)
    max_len = max(len(lt), len(rt))
    l_pad = lt + ((1, 0, ""),) * (max_len - len(lt))
    r_pad = rt + ((1, 0, ""),) * (max_len - len(rt))
    if l_pad < r_pad:
        return -1
    if l_pad > r_pad:
        return 1
    return 0


def _satisfies_clause(locked_ver: str, op: str, target: str) -> bool:
    if op == "==":
        if target.endswith(".*"):
            prefix = target[:-2]
            return locked_ver == prefix or locked_ver.startswith(prefix + ".")
        return _compare_versions(locked_ver, target) == 0
    if op == "===":
        return locked_ver == target
    if op == "!=":
        return _compare_versions(locked_ver, target) != 0
    if op == ">=":
        return _compare_versions(locked_ver, target) >= 0
    if op == "<=":
        return _compare_versions(locked_ver, target) <= 0
    if op == ">":
        return _compare_versions(locked_ver, target) > 0
    if op == "<":
        return _compare_versions(locked_ver, target) < 0
    if op == "~=":
        if _compare_versions(locked_ver, target) < 0:
            return False
        nums = [p for p in target.split(".") if p.isdigit()]
        if len(nums) <= 1:
            return True
        upper_nums = [int(x) for x in nums[:-1]]
        upper_nums[-1] += 1
        upper = ".".join(str(x) for x in upper_nums)
        return _compare_versions(locked_ver, upper) < 0
    return True


def _parse_spec_item(text: str, line_no: int) -> DependencySpec:
    no_marker = text.split(";", 1)[0].strip()
    m = _SPEC_LINE_RE.match(no_marker)
    if not m:
        raise SpecSyntaxError(f"Invalid dependency spec at line {line_no}: '{text}'")
    raw_name = m.group("name")
    rest = m.group("constraints").strip()
    clauses: List[Tuple[str, str]] = []
    if rest:
        clauses = [(op, ver) for op, ver in _CLAUSE_RE.findall(rest)]
        if not clauses:
            raise SpecSyntaxError(f"Unrecognized version constraint at line {line_no}: '{text}'")
    return DependencySpec(
        raw_name=raw_name,
        normalized_name=normalize_pkg_name(raw_name),
        clauses=clauses,
        line=line_no,
    )


class LockfileDriftAuditor:
    """Audits requirements.txt or pyproject.toml specs against pinned lock manifests."""

    def __init__(self, require_manifest_constraints: bool = True) -> None:
        self.require_manifest_constraints = require_manifest_constraints

    def parse_requirements(self, text: str) -> List[DependencySpec]:
        specs: List[DependencySpec] = []
        for idx, raw in enumerate(text.splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-r", "--", "-e")):
                continue
            specs.append(_parse_spec_item(line, idx))
        return specs

    def parse_pyproject(self, toml_text: str) -> List[DependencySpec]:
        specs: List[DependencySpec] = []
        for start_match in _TOML_DEPS_START_RE.finditer(toml_text):
            pos = start_match.end()
            quote_char: Optional[str] = None
            depth = 1
            end_pos = pos
            while end_pos < len(toml_text) and depth > 0:
                ch = toml_text[end_pos]
                if quote_char is not None:
                    if ch == quote_char and toml_text[end_pos - 1] != "\\":
                        quote_char = None
                else:
                    if ch in ('"', "'"):
                        quote_char = ch
                    elif ch == "[":
                        depth += 1
                    elif ch == "]":
                        depth -= 1
                end_pos += 1
            block = toml_text[pos : max(pos, end_pos - 1)]
            for idx, dep_match in enumerate(_QUOTED_STR_RE.finditer(block), start=1):
                specs.append(_parse_spec_item(dep_match.group(1), idx))
        return specs

    def audit_texts(
        self,
        manifest_text: str,
        lock_text: str,
        manifest_format: str = "requirements",
    ) -> AuditReport:
        if manifest_format == "pyproject":
            manifest_specs = self.parse_pyproject(manifest_text)
        else:
            manifest_specs = self.parse_requirements(manifest_text)
        lock_specs = self.parse_requirements(lock_text)

        findings: List[DriftFinding] = []

        # 1. Duplicate specs in manifest
        manifest_by_pkg: Dict[str, List[DependencySpec]] = {}
        for spec in manifest_specs:
            manifest_by_pkg.setdefault(spec.normalized_name, []).append(spec)
        for pkg, items in sorted(manifest_by_pkg.items()):
            if len(items) > 1:
                findings.append(DriftFinding(
                    kind="duplicate_spec",
                    severity="error",
                    package=pkg,
                    detail=f"Package '{pkg}' declared {len(items)} times in manifest",
                ))
            if self.require_manifest_constraints and not any(s.has_constraints for s in items):
                findings.append(DriftFinding(
                    kind="unpinned_manifest",
                    severity="warning",
                    package=pkg,
                    detail=f"Direct dependency '{pkg}' has no version constraint",
                ))

        # 2. Check lockfile pins & duplicates
        lock_versions: Dict[str, str] = {}
        for lspec in lock_specs:
            if lspec.normalized_name in lock_versions:
                findings.append(DriftFinding(
                    kind="duplicate_spec",
                    severity="error",
                    package=lspec.normalized_name,
                    detail=f"Package '{lspec.normalized_name}' appears multiple times in lockfile",
                ))
            if not lspec.is_pinned:
                findings.append(DriftFinding(
                    kind="unpinned_lock",
                    severity="error",
                    package=lspec.normalized_name,
                    detail=f"Lockfile entry '{lspec.raw_name}' is not strictly pinned with ==",
                ))
            else:
                ver = next(v for op, v in lspec.clauses if op in ("==", "==="))
                lock_versions[lspec.normalized_name] = ver

        # 3. Cross-check manifest constraints against locked versions
        for pkg, items in sorted(manifest_by_pkg.items()):
            if pkg not in lock_versions:
                findings.append(DriftFinding(
                    kind="missing_from_lock",
                    severity="error",
                    package=pkg,
                    detail=f"Manifest dependency '{pkg}' missing from lockfile",
                ))
                continue
            locked_ver = lock_versions[pkg]
            for spec in items:
                for op, target in spec.clauses:
                    if not _satisfies_clause(locked_ver, op, target):
                        findings.append(DriftFinding(
                            kind="version_conflict",
                            severity="error",
                            package=pkg,
                            detail=f"Locked {pkg}=={locked_ver} violates manifest '{op}{target}'",
                        ))

        passed = not any(f.severity == "error" for f in findings)
        return AuditReport(
            passed=passed,
            manifest_count=len(manifest_specs),
            lock_count=len(lock_specs),
            findings=findings,
        )
