# Security

## Reporting a weakness

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Please do not
open a public issue for a way past the guard.

A useful report names the DSH version (`dsh --version`), the permission preset, the tool call the model made (tool name
and arguments), and what it returned. A planted test value is enough; never send a real credential.

## In scope

- A file tool (`read`, `read_image`, `write`, `edit`, `grep`, `glob`) that returns content from a refused path.
- A refused call that runs anyway, with all three layers mounted.
- The guard reporting `active` while a layer does not enforce.
- `dsh-guarded` starting DSH while the guard is missing, switched off or broken.
- `harden-check` reporting PASS for a check that should fail.

## Known limits (not vulnerabilities)

These are documented in the README under "Limits": commands built to avoid the text tripwire, `.env` lines inside a
workspace search, short values in `web_search` queries or short URLs, and DSH started without `dsh-guarded`.
