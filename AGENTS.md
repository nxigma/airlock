# RustNX Workspace

This workspace is managed by the RustNX CLI.

## Layout

- `apps/` - executable applications and API hosts.
- `crates/` - reusable libraries.
- `rustnx.toml` - workspace layout and dependency boundary rules.

## Agent Context

Read `.agents/skills/rustnx/SKILL.md` before changing the workspace.

## Common Commands

```bash
rustnx new webapi server --path apps/server
rustnx new library domain --path crates/domain
rustnx ref add domain --project server
rustnx graph
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
