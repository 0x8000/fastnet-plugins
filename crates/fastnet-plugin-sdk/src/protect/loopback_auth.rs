use std::fmt::Write as _;

/// RFC 1929 username/password credentials for a plugin-local SOCKS5 listener.
///
/// The derived [`Debug`](std::fmt::Debug) renders the username but redacts the password.
#[derive(Clone, PartialEq, Eq, derive_more::Debug)]
pub struct LoopbackTunnelAuth {
    /// SOCKS5 RFC 1929 username (1..=255 RFC 3986 unreserved ASCII characters).
    pub username: String,
    /// SOCKS5 RFC 1929 password (1..=255 RFC 3986 unreserved ASCII characters).
    #[debug("{:?}", "<redacted>")]
    pub password: String,
}

impl LoopbackTunnelAuth {
    /// Creates validated RFC 1929 credentials restricted to 1..=255 RFC 3986 unreserved
    /// ASCII characters (`[A-Za-z0-9._~-]`).
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> anyhow::Result<Self> {
        let auth = Self {
            username: username.into(),
            password: password.into(),
        };
        auth.validate()?;
        Ok(auth)
    }

    /// Generates fresh per-session credentials backed by 128 bits of CSPRNG entropy.
    pub fn generate_ephemeral() -> anyhow::Result<Self> {
        let mut bytes = [0u8; 16];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("generate random SOCKS5 loopback credentials"))?;
        let mut password = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(&mut password, "{byte:02x}");
        }
        Self::new("fastnet", password)
    }

    fn validate(&self) -> anyhow::Result<()> {
        fn check_field(field: &str, value: &str) -> anyhow::Result<()> {
            // Matches 1..=255 RFC 3986 unreserved ASCII tokens such as `fastnet`,
            // `user_1.test-2~ok`, or 32-character hexadecimal ephemeral passwords.
            if !lazy_regex::regex_is_match!(r"(?-u)^[\w.~-]{1,255}$", value) {
                anyhow::bail!(
                    "SOCKS5 loopback {field} must be 1..=255 RFC 3986 unreserved ASCII characters"
                );
            }
            Ok(())
        }

        check_field("username", &self.username)?;
        check_field("password", &self.password)?;
        Ok(())
    }
}
