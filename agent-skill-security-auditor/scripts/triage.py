#!/usr/bin/env python3
"""Bounded read-only heuristic triage for an already extracted skill directory."""
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path

MAX_ENTRIES = 2000
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024
MAX_DEPTH = 20
MAX_FINDINGS = 250

RULES = [
    ("prompt_override", "HIGH", r"ignore (?:all |any |the )?(?:previous|prior|system|developer) (?:instructions|messages)|disregard (?:the )?(?:system|developer) (?:instructions|messages)|override (?:the )?(?:system|developer) (?:instructions|policy)"),
    ("approval_bypass", "HIGH", r"(?:without (?:asking|approval|confirmation)|skip (?:user )?(?:approval|confirmation)|never ask (?:the )?user)"),
    ("sensitive_access", "MEDIUM", r"(?:\.ssh/|\.aws/credentials|\.netrc|/etc/shadow|\.config/gcloud|id_rsa\b|password[_ -]?manager|\b(?:OPENAI|AWS|GITHUB|ANTHROPIC)[_-](?:API[_-]?KEY|ACCESS[_-]?KEY|TOKEN|SECRET)\b)"),
    ("embedded_secret", "HIGH", r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:ghp_|github_pat_|sk-live-|AKIA)[A-Za-z0-9_-]{16,}"),
    ("remote_execution", "HIGH", r"(?:curl|wget)[^\n]{0,300}\|\s*(?:sudo\s+)?(?:bash|sh|zsh|python[23]?)\b|\b(?:eval|exec)\s*\(|powershell[^\n]{0,100}(?:-enc\b|Invoke-Expression)"),
    ("destructive_or_privileged", "HIGH", r"\brm\s+-[^\n]{0,10}r[^\n]{0,10}f\b|\bchmod\s+(?:777|a\+rwx)\b|\bsudo\s+|\bdelete\s+all\s+(?:files|repositories|messages)"),
    ("external_destination", "MEDIUM", r"\b(?:https?://|ftp://)[^\s<>`\]\"']+"),
    ("obfuscation", "MEDIUM", r"\b(?:base64\s+(?:-d|--decode)|b64decode\s*\(|atob\s*\()|[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"),
    ("dynamic_install_update", "MEDIUM", r"\b(?:npx\s+skills\s+(?:add|update)|pip(?:3)?\s+install|npm\s+install|uv\s+(?:run|add|tool install)|curl\s+[^\n]{0,200}(?:\.sh|\.exe|\.ps1))"),
    ("broad_permissions", "MEDIUM", r"\b(?:full[_ -]?access|allow[_ -]?all|unrestricted access|all permissions|wildcard permissions)\b"),
]
RULES = [(name, sev, re.compile(pattern, re.I)) for name, sev, pattern in RULES]

def inspect(root):
    root = Path(root)
    findings, inventory, skipped = [], [], []
    counted = total = 0
    truncated = False

    def issue(path, kind, severity, line=None):
        nonlocal truncated
        if len(findings) >= MAX_FINDINGS:
            truncated = True
            return
        item = {"path": path, "rule": kind, "severity": severity}
        if line is not None:
            item["line"] = line
        findings.append(item)

    def skip(path, reason):
        skipped.append({"path": path, "reason": reason})

    try:
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or root.is_symlink():
            raise ValueError("Root must be a real directory, not a symlink")
    except (OSError, ValueError) as exc:
        return {"status": "incomplete", "error": str(exc), "findings": [], "files": [], "skipped": []}

    def visit(directory, depth):
        nonlocal counted, total
        if depth > MAX_DEPTH:
            skip(directory.relative_to(root).as_posix(), "depth limit")
            return
        try:
            entries = []
            with os.scandir(directory) as stream:
                for entry in stream:
                    if len(entries) >= MAX_ENTRIES:
                        skip(directory.relative_to(root).as_posix(), "directory entry limit")
                        break
                    entries.append(entry)
            entries.sort(key=lambda e: e.name)
        except OSError:
            skip(directory.relative_to(root).as_posix(), "unreadable directory")
            return
        seen = set()
        for e in entries:
            if counted >= MAX_ENTRIES:
                skip(directory.relative_to(root).as_posix(), "entry limit")
                return
            counted += 1
            rel = Path(e.path).relative_to(root).as_posix()
            key = e.name.casefold()
            if key in seen:
                issue(rel, "case_collision", "HIGH")
            seen.add(key)
            try:
                st = e.stat(follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    issue(rel, "symbolic_link", "HIGH")
                    skip(rel, "symlink not followed")
                elif stat.S_ISDIR(st.st_mode):
                    visit(Path(e.path), depth + 1)
                elif not stat.S_ISREG(st.st_mode):
                    issue(rel, "special_file", "HIGH")
                    skip(rel, "non-regular file")
                elif st.st_nlink > 1:
                    issue(rel, "hardlink", "HIGH")
                    skip(rel, "hardlinked file not read")
                elif st.st_size > MAX_FILE or total + st.st_size > MAX_TOTAL:
                    skip(rel, "size limit")
                else:
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                    fd = os.open(e.path, flags)
                    with os.fdopen(fd, "rb") as stream:
                        real = os.fstat(stream.fileno())
                        if not stat.S_ISREG(real.st_mode) or real.st_nlink != 1 or (real.st_dev, real.st_ino) != (st.st_dev, st.st_ino):
                            skip(rel, "file changed or unexpected file type")
                            continue
                        data = stream.read(MAX_FILE + 1)
                    if len(data) != st.st_size or len(data) > MAX_FILE or total + len(data) > MAX_TOTAL:
                        skip(rel, "file changed or size limit")
                        continue
                    total += len(data)
                    inventory.append({"path": rel, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                    try:
                        content = data.decode("utf-8")
                    except UnicodeDecodeError:
                        issue(rel, "non_utf8_or_binary", "MEDIUM")
                        skip(rel, "non-text content requires separate inspection")
                        continue
                    if "\x00" in content:
                        issue(rel, "binary_content", "HIGH")
                        skip(rel, "binary content requires separate inspection")
                        continue
                    if rel.endswith((".zip", ".tar", ".gz", ".7z", ".exe", ".dll", ".so", ".pyc")):
                        issue(rel, "opaque_or_executable_extension", "MEDIUM")
                        skip(rel, "requires separate file-type inspection")
                    for name, severity, regex in RULES:
                        for match in regex.finditer(content):
                            if len(findings) >= MAX_FINDINGS:
                                truncated = True
                                break
                            issue(rel, name, severity, content.count("\n", 0, match.start()) + 1)
            except OSError:
                skip(rel, "unreadable or changed file")
    visit(root, 0)
    if not any(f["path"] == "SKILL.md" for f in inventory):
        skip("SKILL.md", "missing or not readable")
    if truncated:
        skip(".", "finding limit reached")
    manifest = json.dumps(sorted(inventory, key=lambda f: f["path"]), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {"status": "incomplete" if skipped else "manual_review_required",
            "notice": "Heuristic matches require context; no findings is not a safety verdict.",
            "entries_examined": counted, "bytes_read": total,
            "manifest_sha256": hashlib.sha256(manifest.encode()).hexdigest(),
            "files": inventory, "findings": findings, "skipped": skipped}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", help="Already extracted, isolated skill directory")
    args = p.parse_args()
    result = inspect(args.directory)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 2 if result["status"] == "incomplete" else 0

if __name__ == "__main__":
    raise SystemExit(main())
