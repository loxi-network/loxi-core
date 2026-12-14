# loxi-core

Domain-independent Loxi contracts and canonical binary codec (Rust).

Core is a standalone `no_std + alloc` crate. It defines structural bindings,
resource arithmetic, authorization and lifecycle interfaces, not Grid, Node,
signature verification, journals or runtime execution. Start authorization
TTL and optional agreed execution cap are separate; provider eligibility and
original barrier evidence are explicit, not physical authorization. See [the current contract](docs/CORE-V1.md)
for the sole wire layout, trust boundaries and offline native/JS/WASM checks.
The historical documentation and fixture filenames do not denote supported
protocol alternatives.

Development and QA use the exact Rust 1.100.1 toolchain pinned in
`rust-toolchain.toml`, including the WASM fixture target. Install it explicitly
without changing the global default; use locked, offline dependency resolution.
