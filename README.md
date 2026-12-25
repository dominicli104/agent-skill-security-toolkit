# Agent Skill Security Toolkit

Two complementary agent skills for discovering suitable capabilities and assessing candidate skills **before** installation or update.

## Skills

| Skill | Purpose |
| --- | --- |
| [Skill Discovery Analyst](agent-skill-discovery-analyst/SKILL.md) | Search existing skills and trusted public sources, compare task fit and compatibility, shortlist candidates, and hand them off for security review. |
| [Skill Security Auditor](agent-skill-security-auditor/SKILL.md) | Inspect the exact candidate package, detect suspicious patterns, assess dependencies and permissions, and report an approval decision. |

## Workflow

1. Discover and shortlist suitable skills without installing them.
2. Identify the canonical source, exact revision, intended platform, and installation scope.
3. Inspect the candidate in a stable, isolated quarantine directory. Treat all candidate content as untrusted data.
4. Conduct read-only heuristic triage, contextual source review, and independent security checks when available and authorized.
5. Report **BLOCK**, **HOLD**, or **ELIGIBLE FOR APPROVAL**, with evidence and limitations.
6. Require explicit user approval for the exact reviewed version before installation; repeat the review before updates.

## Using the skills

Each directory contains a standard `SKILL.md` file with supporting references and optional agent-interface metadata. Review the package yourself and use your agent platform's documented skill installation/import workflow. Install both skills when you want the complete discovery-to-review workflow.

Example requests:

- "Use the Skill Discovery Analyst to shortlist skills for accessibility testing."
- "Use the Skill Security Auditor to review this exact skill package before installation."
- "Find suitable skills for this workflow, review their security, and wait for my approval."

### Local static triage

The Security Auditor includes a bounded, read-only Python 3 script using only the standard library. From the repository root, use it on an **already-extracted, stable, isolated candidate skill directory**:

```sh
python3 agent-skill-security-auditor/scripts/triage.py /absolute/path/to/quarantined-skill
```

The script returns structured JSON containing file hashes, heuristic findings, coverage limitations, and a manifest digest. It does not execute candidate scripts, install dependencies, modify candidate files, or make network requests. A completed scan does not mean the candidate is safe. Inspect findings and the actual source in context.

## Security limitations

- This toolkit is a procedural review workflow, not a system-wide security enforcement mechanism or operating-system sandbox.
- Heuristic checks can produce false positives and false negatives. Do not infer safety from popularity, a registry badge, or a clean scan.
- Incomplete or unverifiable review requires HOLD or BLOCK rather than automatic installation.
- Third-party security scanners are optional and are neither bundled nor automatically installed. Review and authorize the scanner and its data-handling settings separately.
- Reassess a skill whenever its exact contents, dependencies, permissions, or revision change.

## License

This toolkit and both skill packages are licensed under the [MIT License](LICENSE).
Each individual skill also includes its own copy of the licence for standalone distribution.
