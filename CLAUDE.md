# Project guidelines

The maintainers load a shared way of working for all Bingle repositories (issues, security bugs, worktrees and the pull request flow) from their own Claude settings. This file holds what is specific to this repository, including the code and test conventions every contributor follows. It wins where the two differ.

## Code and test conventions

- Put unit and integration tests in the `tests` directory, in a subfolder matching the `src` subfolder (tests for `src/api` go in `tests/api`). Don't put tests inline with the code.
- Mark every test with `#[test]`, with any `#[cfg(...)]` as a separate attribute, so IntelliJ can discover it.
- Reference every test in `Cargo.toml`.
- Don't give traits default method bodies outside test-only code. A default used for testing must panic if called in non-test code.
- Keep state in a struct, not global or thread-local storage, except in very special cases: ask first.
- Check that a call returning `Option` succeeded before using the value.
- Don't prefix an in-use parameter name with `_`: that prefix marks a parameter as intentionally unused.
- Don't use Title Case in comments.
- Expand acronyms on first use in documents.
- Any shell command you write, in docs, PRs or issues, must be a single line with no backslash continuations, so it can be copied, pasted and run as-is.

## Worktrees

- The root checkout holds `master`. Develop in a worktree under `.claude/worktrees/`.

## Continuous integration (GitHub Actions)

- Actions must run on the Node 24 runtime: Node 20 is end of life (EOL). Pin every action to a major version whose runtime is `node24` (for example `actions/checkout@v5`) so no Node 20 deprecation warnings appear. Composite (shell) actions have no Node runtime and are exempt.
- Every workflow must set a `concurrency` group with `cancel-in-progress: true`, so a superseded run for the same ref is cancelled and stale runs don't pile up.

## Before creating a PR

1. Run `cargo test` for the workspace and verify all tests pass with no warnings.
2. Ensure the `blockchain_ops` and `algo_ops` crates build (`cargo build`).
3. Ensure `cargo clippy --workspace --all-targets` and `cargo fmt --check` pass.
4. Build the docs with warnings denied, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, so broken or private intra-doc links fail locally rather than in continuous integration, which treats warnings as errors.
