use xidl_build::Builder;

/// Library directory holding the API `xidl.toml` manifest. Passing the
/// directory makes `xidlc` compile every input the manifest declares.
const API_LIB: &str = "api";

fn main() {
    println!("cargo:rerun-if-changed={API_LIB}/xidl.toml");
    for entry in std::fs::read_dir(API_LIB).expect("read API library directory") {
        let path = entry.expect("read API directory entry").path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("idl") {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }

    let generate_clients = std::env::var_os("CARGO_FEATURE_CLIENT").is_some();
    Builder::new()
        .with_lang("rust-axum")
        .with_client(generate_clients)
        .compile(&[API_LIB])
        .expect("failed to compile plugin API bindings");
}
