# Contributing

This kit stands between a model and people's keys. A change is welcome when it keeps every guarantee in the README
and proves it with a test.

## Before you start

- A way past the guard is a security report, not an issue: use GitHub's private vulnerability reporting (Security tab,
  "Report a vulnerability"). [SECURITY.md](SECURITY.md) says what to include.
- A bug, a false refusal or an idea can be a public issue. Name the DSH version (`dsh --version`) and the tool call.

## Setup

Node 26 or later.

    npm ci
    npm run check          # typecheck, Biome lint, unit tests, build

## The test suites

- Unit tests (`npm test`) run on every `npm run check`.
- The real-DSH suite: `DSH_BIN=$(command -v dsh) npm run test:integration`. The OS-sandbox test also needs `SRT_BIN`
  (sandbox-runtime, installed separately) and is skipped without it.
- The real-model suite is optional: set `REAL_MODEL_URL` and `DSH_BIN` and run `node --test tests-real-model/`.
- Build before the integration and real-model suites: they load `lib/`, not `src/`.

## What a pull request needs

- A change to a refusal rule, the command reader, the URL check, redaction or the sandbox settings comes with a test
  that fails without the change.
- When a claim in README.md or SECURITY.md changes, update it in the same pull request.
- CI green: the `upstream` workflow runs the suites on macOS and Linux against DSH `latest`, `next` and `alpha`.
- Commits: a one-line subject `type: description`, and a body when the reason is not obvious.
- Fixtures hold no real paths, hostnames or keys. Use a synthetic home such as `/Users/x`, and build credential-shaped
  test values from parts, as the redaction tests do.

## What gets a quick no

- Weakening a deny list, a fail-closed path or a timeout to make a test pass.
- A runtime dependency: the kit has none on purpose.
- Any new path that sends data off the machine.

## Using a coding agent

Point it at [AGENTS.md](AGENTS.md): the same rules, written for agents, with the documented limits it must not
"fix" by loosening.

## License

Contributions are accepted under the MIT License, the same as the rest of the repository.
