# AGENTS

## Scope

This repository is the FastNet connector plugin workspace. Members are `crates/fastnet-plugin-api`, `crates/fastnet-plugin-sdk`, and `fastnet-plugin-clash`.

## Nested Instructions

- Before changing Rust code, MUST read `agents/code-style.md` and follow it.
- Before changing a `justfile`, MUST follow the Justfile section in this file.

## Boundaries

- This repository MUST NOT contain a path dependency, filesystem path, or name that points at the FastNet host checkout, a parent-relative host crate, the host protocol crate, the host DNS crate, the host sandbox crate, the TUN driver crate, or a host-only IDL file.
- Every path dependency MUST resolve to a crate inside this repository.
- `crates/fastnet-plugin-sdk` MUST contain plugin-side code. Host bundle installers, host publisher verifiers, the host control client, host socket-protect servers, and TUN device providers are FORBIDDEN in this repository.

## Tests

- Production code and unit test bodies MUST live in separate files.
- A module with one test file MUST place that file at `mod/tests.rs`.
- A module with multiple test files MUST place them under `mod/tests/`.
- Every bug fix MUST add or update a regression test in the owning crate.
- `just test` MUST pass.
- `just lint` MUST pass.

## Module Architecture

- Each file under `*/src/` MUST define one primary struct, along with its auxiliary structs and methods. Data-only structs are exempt from the one-struct limit.
- Every handwritten file under `*/src/` MUST contain at most 400 lines.
- Functions and methods MUST NOT declare more than 4 parameters.
- A parameter set of 5 or more inputs MUST be a domain struct, an options struct, or a builder.
- New behavior outside `utils.rs` MUST live on a domain type, a trait implementation, or a builder.
- Names of data conversions, snapshots, modules, and helper types MUST NOT use `project`, `projection`, or `projector`.

## Justfile

- A recipe MUST NOT depend on the directory from which `just` was invoked.
- A recipe that uses a relative path MUST set `[working-directory(source_directory())]` or an explicit `[working-directory('...')]`.
- A recipe that runs a binary built by this workspace MUST declare the build recipe as a prerequisite.

## Validation

- `cargo test --workspace` MUST finish with 0 failures.
- `cargo clippy --workspace --all-targets -- -D warnings` MUST finish with 0 warnings.
- `cargo fmt --all -- --check` MUST finish with a clean diff.
