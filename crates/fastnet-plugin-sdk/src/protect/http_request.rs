use url::Url;

/// Outgoing HTTP/1.1 request descriptor sent through [`super::ProtectedHttpClient`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// HTTP verb (`GET`, `POST`, `DELETE`).
    pub method: String,
    /// Full `http://` or `https://` target URL.
    pub url: String,
    /// Optional Bearer authorization token.
    pub bearer_token: Option<String>,
    /// Optional `If-None-Match` ETag header for conditional GET.
    pub if_none_match: Option<String>,
    /// Optional UTF-8 JSON request body.
    pub json_body: Option<String>,
}

impl HttpRequest {
    pub(super) fn encode(&self, url: &Url, user_agent: &str) -> anyhow::Result<Vec<u8>> {
        fn ensure_no_crlf(field: &str, value: &str) -> anyhow::Result<()> {
            if value.contains('\r') || value.contains('\n') {
                anyhow::bail!("HTTP request {field} must not contain CR or LF characters");
            }
            Ok(())
        }

        ensure_no_crlf("method", &self.method)?;
        ensure_no_crlf("User-Agent", user_agent)?;

        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("format HTTP request missing host"))?;
        let host_header = match url.port() {
            None => host.to_string(),
            Some(port) => format!("{host}:{port}"),
        };
        ensure_no_crlf("Host", &host_header)?;

        let mut path_and_query = url.path().to_string();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(query) = url.query() {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }

        let body_bytes = self.json_body.as_deref().unwrap_or("").as_bytes();
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            self.method, path_and_query, host_header
        );
        if let Some(token) = self
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            ensure_no_crlf("Authorization bearer token", token)?;
            out.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(etag) = self
            .if_none_match
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            ensure_no_crlf("If-None-Match header", etag)?;
            out.push_str(&format!("If-None-Match: {etag}\r\n"));
        }
        if self.json_body.is_some() {
            out.push_str("Content-Type: application/json\r\n");
            out.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        } else if self.method.eq_ignore_ascii_case("POST") {
            out.push_str("Content-Length: 0\r\n");
        }
        out.push_str("\r\n");

        let mut raw = out.into_bytes();
        raw.extend_from_slice(body_bytes);
        Ok(raw)
    }
}
