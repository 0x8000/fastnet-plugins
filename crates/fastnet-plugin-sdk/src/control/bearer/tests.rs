use super::BearerTokenAuth;

#[test]
fn verifies_case_insensitive_bearer_tokens_and_rejects_mismatches() {
    assert!(BearerTokenAuth::verify_header(
        Some("Bearer secret-token"),
        "secret-token"
    ));
    assert!(BearerTokenAuth::verify_header(
        Some("  bEaReR\tsecret-token  "),
        "secret-token"
    ));
    assert!(!BearerTokenAuth::verify_header(None, "secret-token"));
    assert!(!BearerTokenAuth::verify_header(
        Some("Basic secret-token"),
        "secret-token"
    ));
    assert!(!BearerTokenAuth::verify_header(
        Some("Bearer wrong-token"),
        "secret-token"
    ));
    assert!(!BearerTokenAuth::verify_header(Some("Bearer "), ""));
}
