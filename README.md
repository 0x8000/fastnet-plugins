# fastnet-plugins

Rust workspace for FastNet connector plugins. Plugins build, sign, and run against `fastnet-plugin-api` and `fastnet-plugin-sdk` with no host-repo path dependency.

## Layout

- `crates/fastnet-plugin-api` compiles `api/connector_plugin.idl` and `api/target_gateway.idl` with `xidl-build`. Enable the `client` feature for generated HTTP clients.
- `crates/fastnet-plugin-sdk` is the plugin-side SDK:
  - `args`, `process`, `concurrency` — CLI flags, standalone runtime, task scopes
  - `bundle` — manifest, Ed25519 signing, `.fnplugin` packaging, archive read-back
  - `control` — `ConnectorPluginControl` server
  - `sync`, `http_gateway` — target gateway push/heartbeat
  - `protect` — `SocketProtectClient`, protected dialer, and HTTP client
  - `install`, `utils` — update-safe install paths, hashing, plugin ids
- `fastnet-plugin-clash` is the Clash/Mihomo connector (`meow-rs` rev `da6fa7076a1104f7be659f2148634441f69504bb`), including the Android Gradle project.

## Build, test, lint

Install repository tools with `mise`:

```bash
mise install
just test
just lint
```

`just test` runs `cargo test --workspace`. `just lint` runs Clippy with `-D warnings` and `cargo fmt --all -- --check`.

Clash aliases: `just build-clash`, `just package-clash`, `just build-clash-android`, `just test-clash-android`.

## Package and sign

```bash
cargo run -p fastnet-plugin-clash -- --fastnet-plugin-manifest
cargo run -p fastnet-plugin-clash -- \
  --pack-bundle dist/fastnet-plugin-clash.fnplugin \
  --publisher github.com:0x8000/fastnet-plugins \
  --signing-key "$FASTNET_PLUGIN_SIGNING_KEY_FILE"
cargo run -p fastnet-plugin-clash -- \
  --write-android-manifest fastnet-plugin-clash/android/app/src/main/assets/fastnet-plugin/manifest.json
```

`--publisher` is a DNS hostname or `github.com:owner/repo`. Leave it unset for a self-signed bundle. `--signing-key` loads an Ed25519 PKCS#8 key file or creates one with mode `0600` when the path is missing.

Android Gradle commands use `fastnet-plugin-clash/android/gradlew`.

## Publisher keys

`.well-known/fastnet-plugins.json` is the public Ed25519 key manifest for `github.com:0x8000/fastnet-plugins`. Each `keys` entry is base64 for 32 raw bytes. Release bundles signed with `--publisher github.com:0x8000/fastnet-plugins` must use one of those keys.

## CI and releases

- `.github/workflows/ci.yaml` runs on manual `workflow_dispatch`: checks formatting, Clippy, tests, the publisher manifest, and `Cargo.lock`, then packages all six targets without uploading a GitHub Release.
- `.github/workflows/build-artifacts.yaml` builds Linux x86_64, Linux aarch64, macOS aarch64, Windows x86_64, Windows aarch64, and Android arm64-v8a release APKs (statically linked against `libc++_static` + `libc++abi`).
- `.github/workflows/release-please.yaml` opens release PRs from `master` and uploads GitHub Release assets when a release is created. `release-please` bumps `Cargo.toml`, the Android `versionName`, and the Android plugin manifest. Android `versionCode` is `major * 10000 + minor * 100 + patch`.
- `.github/workflows/release.yaml` packages and uploads assets for `v*` tags and manual `workflow_dispatch`.
- `.github/dependabot.yml` and `.github/workflows/dependabot-automerge.yml` keep GitHub Actions versions up to date.

Optional GitHub Actions secrets:

- `RELEASE_PLEASE_TOKEN` — token used by release-please. Falls back to `GITHUB_TOKEN`.
- `FASTNET_PLUGIN_SIGNING_KEY` — base64 PKCS#8 Ed25519 signing key. When unset, packaging uses a temporary self-signed key and does not set a publisher.
- `ANDROID_SIGNING_PRIVATE_KEY`, `ANDROID_SIGNING_CERTIFICATE`, `ANDROID_SIGNING_PRIVATE_KEY_PASSWORD` (same PEM format as `fastnet`) or `FASTNET_ANDROID_KEYSTORE_BASE64`, `FASTNET_ANDROID_KEYSTORE_PASSWORD`, `FASTNET_ANDROID_KEY_ALIAS`, `FASTNET_ANDROID_KEY_PASSWORD` — sign the Android release APK. When unset, CI builds a release APK signed with an ephemeral self-signed certificate.
