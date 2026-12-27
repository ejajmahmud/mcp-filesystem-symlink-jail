"""MCP Filesystem Symlink Jail for canonical containment and ordered glob ACLs."""
from .core import (
    FilesystemJail,
    FilesystemJailError,
    GlobRule,
    JailDecision,
    JailPolicy,
    match_glob,
)

__version__ = "0.1.0"
__all__ = [
    "FilesystemJail",
    "FilesystemJailError",
    "GlobRule",
    "JailDecision",
    "JailPolicy",
    "match_glob",
]
