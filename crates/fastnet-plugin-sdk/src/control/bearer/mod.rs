#[cfg(test)]
mod tests;

use aws_lc_rs::constant_time::verify_slices_are_equal;

/// Constant-time HTTP `Authorization: Bearer <token>` verifier shared across local control servers.
pub struct BearerTokenAuth;

impl BearerTokenAuth {
    /// Returns whether `authorization_header` carries a case-insensitive `Bearer` scheme whose
    /// token matches `expected_token` in constant time.
    pub fn verify_header(authorization_header: Option<&str>, expected_token: &str) -> bool {
        if expected_token.is_empty() {
            return false;
        }
        let Some(raw) = authorization_header else {
            return false;
        };
        // Matches HTTP Bearer authorization headers such as `Bearer tok123` or `bearer tok123`
        // with one or more ASCII spaces or tabs separating the scheme and token.
        let Some((_, provided)) =
            lazy_regex::regex_captures!(r"(?i)^bearer[ \t]+(.+)$", raw.trim())
        else {
            return false;
        };
        verify_slices_are_equal(provided.trim().as_bytes(), expected_token.as_bytes()).is_ok()
    }
}
