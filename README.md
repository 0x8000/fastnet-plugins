# fastnet-plugins

Rust workspace for FastNet connector plugins. Plugins build, sign, and run against `fastnet-plugin-api` and `fastnet-plugin-sdk` with no host-repo path dependency.

## Layout

- `crates/fastnet-plugin-api` compiles `api/connector_plugin.idl` and `api/target_gateway.idl` with `xidl-build`. Enable the `client` feature for generated HTTP clients.
- `crates/fastnet-plugin-sdk` is the plugin-side SDK:
  - `args`, `process`, `concurrency` — CLI flags, standalone runtime, task scopes
  - `bundle` — manifest, Ed25519 signing, zip packaging, archive read-back
  - `control` — `ConnectorPluginControl` server
  - `sync`, `http_gateway` — target gateway push/heartbeat
  - `protect` — `SocketProtectClient`, protected dialer, and HTTP client
  - `install`, `utils` — update-safe install paths, hashing, plugin ids
- `fastnet-plugin-clash` is the Clash/Mihomo connector (`meow-rs` rev `da6fa7076a1104f7be659f2148634441f69504bb`), including the Android Gradle project.

## Build, test, lint

```bash
just test
just lint
```

`just test` runs `cargo test --workspace`. `just lint` runs Clippy with `-D warnings` and `cargo fmt --all -- --check`.

Clash aliases: `just build-clash`, `just package-clash`, `just build-clash-android`, `just test-clash-android`.

## Package and sign

```bash
cargo run -p fastnet-plugin-clash -- --fastnet-plugin-manifest
cargo run -p fastnet-plugin-clash -- \
  --pack-zip dist/fastnet-plugin-clash.zip \
  --publisher github.com:0x8000/fastnet-plugins \
  --signing-key "$HOME/.local/state/fastnet/plugins/clash/clash-signer.key"
cargo run -p fastnet-plugin-clash -- \
  --write-android-manifest fastnet-plugin-clash/android/app/src/main/assets/fastnet-plugin/manifest.json
```

`--publisher` is a DNS hostname or `github.com:owner/repo`. Leave it unset for a self-signed bundle. `--signing-key` loads an Ed25519 PKCS#8 key file or creates one with mode `0600` when the path is missing.

Android Gradle commands use `fastnet-plugin-clash/android/gradlew`.
