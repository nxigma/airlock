---
name: rustnx
description: Work in the airlock-relay RustNX workspace. Use for Rust, RustNX, workspace layout, Cargo, and agent guidance.
---

# RustNX Workspace

This project uses the RustNX framework.

## Layout

- `apps/` contains executable applications and API hosts.
- `crates/` contains reusable libraries.
- `rustnx.toml` records workspace layout and boundary rules.

## Rules

- Use the `rustnx` facade crate for framework APIs.
- Add inter-crate dependencies with `rustnx ref add <target> --project <source>`.
- Inspect the workspace with `rustnx workspace list` and `rustnx graph`.
- Verify changes with `cargo fmt --all`, workspace clippy, and workspace tests.
