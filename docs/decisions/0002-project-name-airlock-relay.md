# 0002 — Project Name: airlock-relay

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

The reference GitHub repo is also named **"RelayGate"** (`rootless-sec/relaygate`). `REQUIREMENT.md` still uses the word "Relaygate" in several places. If this project is published (build in public), an identical name risks confusion and search collisions.

## Decision

The project, repository, binary, and public-facing name is **airlock-relay**. The term "Relaygate" is no longer used in new documentation or code.

## Consequences

- The name follows the workspace directory (`airlock-relay`) and does not collide with the reference repo.
- Remaining "Relaygate" references in `REQUIREMENT.md` should be replaced the next time that document is touched.
- Metric names use the `airlock_` prefix (renamed from `relaygate_*` on 2026-12-10, before any dashboard or alert depended on them).
