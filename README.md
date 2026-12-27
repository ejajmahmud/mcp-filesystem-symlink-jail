# MCP Filesystem Symlink Jail ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP Filesystem Symlink Jail Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-filesystem-symlink-jail/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-filesystem-symlink-jail?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-filesystem-symlink-jail/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP Filesystem Symlink Jail** is a production-ready developer tool and connector: Enforces workspace path jailing with canonical symlink and ancestor resolution plus ordered allow/deny glob rules.

---

## 🚀 Problem Statement

Filesystem MCP servers that rely only on string prefix checks or os.path.normpath are bypassed by symlink chains, dangling write paths through symlinked parent directories, and missing ordered deny globs for sensitive files like .env or .git.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Req["FS Request (path, action)"] --> Norm["Path & Drive Guard"]
    Norm --> Walk["Component & Ancestor Symlink Resolver"]
    Walk --> Contain{"Inside Jail Root?"}
    Contain -->|No| Deny1["DENY: SYMLINK_OR_TRAVERSAL_ESCAPE"]
    Contain -->|Yes| Rules["Ordered Allow/Deny Glob Engine"]
    Rules -->|Match Allow| Ok["ALLOW + Canonical Path"]
    Rules -->|Match Deny / Default| Deny2["DENY: POLICY_DENIED"]
```

---

## 📊 Performance Benchmarks

| Metric | Prefix `startswith` | `os.path.abspath` | MCP Filesystem Symlink Jail | Improvement |
|---|---|---|---|---|
| Sibling Prefix Escape (`/app_sec`) | Bypassed | Vulnerable w/o slash | Component-safe containment | **Zero prefix bypass** |
| Dangling Write via Symlink Dir | Bypassed | Misses non-existent leaf | Resolves deepest ancestor | **Blocks symlink escapes** |
| `.env` / `.git` Access Control | None | None | Ordered `**` allow/deny globs | **Granular per-action ACL** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_filesystem_symlink_jail
```

### Python API

```python
from mcp_filesystem_symlink_jail import GlobRule, JailPolicy, FilesystemJail

policy = JailPolicy(
    rules=(
        GlobRule("deny", "**/.env*", ("read", "write", "delete")),
        GlobRule("allow", "src/**", ("read", "write")),
        GlobRule("allow", "**", ("read",)),
    )
)
jail = FilesystemJail("/workspace/app", policy=policy, virtual_symlinks={"/workspace/app/leak": "/etc"})
print(jail.authorize("src/main.py", "write").allowed)
print(jail.authorize("leak/passwd", "read").reason)
```

### CLI Usage

```bash
mcp-filesystem-symlink-jail --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
