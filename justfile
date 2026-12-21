set shell := ["bash", "-c"]

mod fastnet-plugin-clash

alias build-clash := fastnet-plugin-clash::build
alias package-clash := fastnet-plugin-clash::package
alias build-clash-android := fastnet-plugin-clash::build-android
alias test-clash-android := fastnet-plugin-clash::test-android

[working-directory(source_directory())]
test:
    cargo test --workspace

[working-directory(source_directory())]
lint:
    cargo clippy --workspace --all-targets -- -D warnings
    cargo fmt --all -- --check
