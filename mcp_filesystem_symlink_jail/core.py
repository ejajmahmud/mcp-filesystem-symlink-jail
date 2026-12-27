"""Canonical symlink/ancestor jail containment and ordered allow/deny glob permissions."""
import os
import posixpath
import re
from dataclasses import dataclass
from typing import Dict, Optional, Sequence, Tuple


VALID_ACTIONS = ("read", "write", "delete")


class FilesystemJailError(ValueError):
    """Raised when jail root or rule configuration is invalid."""


@dataclass(frozen=True)
class GlobRule:
    """Ordered allow or deny glob permission rule."""

    effect: str  # "allow" or "deny"
    pattern: str
    actions: Tuple[str, ...] = VALID_ACTIONS

    def __post_init__(self) -> None:
        if self.effect not in ("allow", "deny"):
            raise FilesystemJailError(f"Rule effect must be 'allow' or 'deny', got {self.effect!r}.")
        if not self.pattern:
            raise FilesystemJailError("Glob pattern must be non-empty.")
        for act in self.actions:
            if act not in VALID_ACTIONS:
                raise FilesystemJailError(f"Unsupported action {act!r}.")


@dataclass(frozen=True)
class JailPolicy:
    """Ordered rule list evaluated top-to-bottom with default-deny fallback."""

    rules: Tuple[GlobRule, ...] = (GlobRule("allow", "**", ("read", "write", "delete")),)
    allow_symlinks_inside_jail: bool = True


@dataclass(frozen=True)
class JailDecision:
    """Result of authorizing a filesystem path and action against the jail."""

    allowed: bool
    reason: str
    requested_path: str
    action: str
    canonical_path: Optional[str] = None
    relative_path: Optional[str] = None
    matched_rule: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "requested_path": self.requested_path,
            "action": self.action,
            "canonical_path": self.canonical_path,
            "relative_path": self.relative_path,
            "matched_rule": self.matched_rule,
        }


def _glob_to_regex(pattern: str) -> re.Pattern:
    pat = pattern.replace("\\", "/").lstrip("/")
    i = 0
    n = len(pat)
    regex_parts: list = ["^"]
    while i < n:
        if pat[i : i + 3] == "**/":
            regex_parts.append("(?:.+/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            regex_parts.append(".*")
            i += 2
        elif pat[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(pat[i]))
            i += 1
    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def match_glob(pattern: str, rel_posix_path: str) -> bool:
    """Match a POSIX relative path against a **-aware glob pattern."""
    norm_rel = rel_posix_path.replace("\\", "/").lstrip("/")
    return _glob_to_regex(pattern).match(norm_rel) is not None


def _is_contained(root_norm: str, candidate_norm: str) -> bool:
    if root_norm == "/":
        return candidate_norm.startswith("/")
    return candidate_norm == root_norm or candidate_norm.startswith(root_norm + "/")


class FilesystemJail:
    """Workspace filesystem jail enforcing canonical containment and ordered glob ACLs."""

    def __init__(
        self,
        root_dir: str,
        policy: Optional[JailPolicy] = None,
        virtual_symlinks: Optional[Dict[str, str]] = None,
        use_os_fs: bool = True,
    ) -> None:
        if not root_dir or "\x00" in root_dir:
            raise FilesystemJailError("root_dir must be a valid non-empty path.")
        self.use_os_fs = use_os_fs
        self.policy = policy or JailPolicy()
        self.virtual_symlinks: Dict[str, str] = {}
        if virtual_symlinks:
            for src, dst in virtual_symlinks.items():
                self.virtual_symlinks[self._norm_posix(src)] = self._norm_posix(dst)

        if use_os_fs:
            self.root_real = os.path.realpath(root_dir)
        else:
            self.root_real = self._norm_posix(root_dir)
        self.root_posix = self._norm_posix(self.root_real)

    @staticmethod
    def _norm_posix(path: str) -> str:
        p = path.replace("\\", "/")
        if re.match(r"^[A-Za-z]:/", p):
            drive = p[:2].lower()
            rest = posixpath.normpath(p[2:])
            return f"{drive}{rest}"
        return posixpath.normpath(p)

    def _resolve_with_virtual_symlinks(self, candidate_posix: str) -> Tuple[str, bool]:
        """Resolve virtual symlinks component-by-component with loop protection."""
        current = candidate_posix
        saw_symlink = False
        for _ in range(16):
            replaced = False
            parts = current.split("/")
            prefix = ""
            for idx, part in enumerate(parts):
                if idx == 0 and (part == "" or part.endswith(":")):
                    prefix = part or "/"
                    continue
                prefix = f"{prefix}/{part}" if prefix != "/" else f"/{part}"
                if prefix in self.virtual_symlinks:
                    saw_symlink = True
                    target = self.virtual_symlinks[prefix]
                    remainder = "/".join(parts[idx + 1 :])
                    current = self._norm_posix(f"{target}/{remainder}" if remainder else target)
                    replaced = True
                    break
            if not replaced:
                return current, saw_symlink
        raise FilesystemJailError("Symlink loop exceeded maximum depth.")

    def authorize(self, requested_path: str, action: str = "read") -> JailDecision:
        """Resolve requested_path safely inside the jail and evaluate ordered glob rules."""
        if action not in VALID_ACTIONS:
            raise FilesystemJailError(f"Invalid action {action!r}; expected one of {VALID_ACTIONS}.")
        if not isinstance(requested_path, str) or not requested_path.strip() or "\x00" in requested_path:
            return JailDecision(False, "INVALID_PATH", str(requested_path), action)

        cleaned = requested_path.replace("\\", "/").strip()
        if cleaned.startswith("//") or re.match(r"^[A-Za-z]:[^/]", cleaned):
            return JailDecision(False, "PATH_OUTSIDE_JAIL", requested_path, action)
        if re.match(r"^[A-Za-z]:/", cleaned):
            req_drive = cleaned[:2].lower()
            root_drive = self.root_posix[:2].lower() if re.match(r"^[A-Za-z]:/", self.root_posix) else ""
            if req_drive != root_drive:
                return JailDecision(False, "PATH_OUTSIDE_JAIL", requested_path, action)

        # Normalize requested path relative to root_posix
        if cleaned.startswith("/") or re.match(r"^[A-Za-z]:/", cleaned):
            candidate_norm = self._norm_posix(cleaned)
        else:
            candidate_norm = self._norm_posix(f"{self.root_posix}/{cleaned}")

        if not _is_contained(self.root_posix, candidate_norm):
            return JailDecision(False, "PATH_TRAVERSAL_ESCAPE", requested_path, action)

        # Resolve virtual symlinks (even on dangling ancestor segments)
        try:
            virt_resolved, saw_symlink = self._resolve_with_virtual_symlinks(candidate_norm)
        except FilesystemJailError:
            return JailDecision(False, "SYMLINK_LOOP", requested_path, action)

        if not _is_contained(self.root_posix, virt_resolved):
            return JailDecision(False, "SYMLINK_ESCAPE", requested_path, action)

        # Resolve real OS symlinks and ancestors if enabled
        final_posix = virt_resolved
        final_canonical = virt_resolved
        if self.use_os_fs:
            rel_from_root = posixpath.relpath(virt_resolved, self.root_posix)
            os_candidate = self.root_real if rel_from_root == "." else os.path.join(self.root_real, *rel_from_root.split("/"))
            os_real = os.path.realpath(os_candidate)
            final_canonical = os_real
            final_posix = self._norm_posix(os_real)
            if not _is_contained(self.root_posix, final_posix):
                return JailDecision(False, "SYMLINK_ESCAPE", requested_path, action)
            if os.path.islink(os_candidate):
                saw_symlink = True

        if saw_symlink and not self.policy.allow_symlinks_inside_jail:
            return JailDecision(False, "SYMLINK_FORBIDDEN", requested_path, action)

        rel_posix = "." if final_posix == self.root_posix else posixpath.relpath(final_posix, self.root_posix)

        for rule in self.policy.rules:
            if action not in rule.actions:
                continue
            if match_glob(rule.pattern, rel_posix):
                rule_label = f"{rule.effect}:{rule.pattern}"
                if rule.effect == "allow":
                    return JailDecision(
                        allowed=True,
                        reason="ALLOWED",
                        requested_path=requested_path,
                        action=action,
                        canonical_path=final_canonical,
                        relative_path=rel_posix,
                        matched_rule=rule_label,
                    )
                return JailDecision(
                    allowed=False,
                    reason="POLICY_DENIED",
                    requested_path=requested_path,
                    action=action,
                    canonical_path=final_canonical,
                    relative_path=rel_posix,
                    matched_rule=rule_label,
                )

        return JailDecision(
            allowed=False,
            reason="DEFAULT_DENY",
            requested_path=requested_path,
            action=action,
            canonical_path=final_canonical,
            relative_path=rel_posix,
        )
