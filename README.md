# loxi-core
Domain-independent Loxi protocol, contracts and types (Rust)

Core V1 is a standalone `no_std + alloc` contract crate. It does not run the Grid,
execute workloads, verify signatures or persist leases. See [the V1 contract](docs/CORE-V1.md)
for the canonical wire format, trust boundaries, lifecycle obligations, compatibility
and offline native/WASM verification.
