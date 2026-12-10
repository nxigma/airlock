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
- Internal metric prefixes (`relaygate_*`) may be kept temporarily or renamed to `airlock_*` when metrics implementation starts; a naming decision for metrics can be recorded separately if needed.
