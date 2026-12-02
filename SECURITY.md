# Security

## Reporting a weakness

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Please do not
open a public issue for a way past the guard.

A useful report names the DSH version (`dsh --version`), the permission preset, the tool call the model made (tool name
and arguments), and what it returned. A planted test value is enough; never send a real credential.

## In scope

- A file tool (`read`, `read_image`, `write`, `edit`, `str_replace_editor`, `grep`, `glob`) that returns content from a
  refused path, or any spelling of a path (open prefixes, links, letter case, Unicode forms) that meets a looser rule
  than its plain spelling.
- A write that matches a `protectWrite` pattern, or a call `noEscalation` should refuse, that is not refused.
- A refused call that runs anyway, with all three layers mounted.
- The guard reporting `active` while a layer does not enforce.
- `dsh-guarded` starting DSH while the guard is missing, switched off or broken.
- `harden-check` reporting PASS for a check that should fail.
- A secret that a gitleaks rule recognizes reaching the model in a tool result's text while redaction is on, or a
  result shown unredacted after its scan failed or timed out.
- A write, edit or command carrying a redaction marker that is not refused.
- An `x-deepseek-harness-*` header or top-level `dsh_*` field leaving in a request made through the global `fetch`
  while the fetch guard is on.

## Known limits (not vulnerabilities)

These are documented in the README under "Limits": commands built to avoid the text tripwire, `.env` lines inside a
workspace search, short values in `web_search` queries or short URLs, and DSH started without `dsh-guarded`.
