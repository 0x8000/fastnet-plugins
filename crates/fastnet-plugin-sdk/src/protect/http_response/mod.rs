use std::io;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::HttpOptions;

const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Decoded HTTP/1.1 response returned by [`super::ProtectedHttpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP response status code.
    pub status: u16,
    /// Optional ETag response header value.
    pub etag: Option<String>,
    /// Case-preserving UTF-8 response headers decoded from the HTTP status block.
    pub headers: Vec<(String, String)>,
    /// Fully decoded response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the first trimmed header matching `name` ASCII case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(super) async fn read_from(
        stream: &mut (impl AsyncRead + Unpin),
        options: HttpOptions,
    ) -> anyhow::Result<Self> {
        let mut buf = BytesMut::with_capacity(4096);
        let head = Self::read_through(stream, &mut buf, b"\r\n\r\n", MAX_HEADER_BYTES).await?;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Response::new(&mut headers);
        if parsed.parse(&head)?.is_partial() {
            anyhow::bail!("incomplete HTTP response headers");
        }
        let status = parsed
            .code
            .ok_or_else(|| anyhow::anyhow!("HTTP response missing status code"))?;
        let collected_headers: Vec<(String, String)> = parsed
            .headers
            .iter()
            .filter_map(|h| {
                let val = std::str::from_utf8(h.value).ok()?.trim();
                Some((h.name.to_string(), val.to_string()))
            })
            .collect();
        let etag = Self::header_slice(parsed.headers, "etag")
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let limit = options.max_response_body_bytes;
        let body = if matches!(status, 204 | 304) {
            Vec::new()
        } else if Self::is_chunked(parsed.headers) {
            Self::read_chunked(stream, &mut buf, limit).await?
        } else if let Some(length) = Self::content_length(parsed.headers)? {
            if length > limit {
                anyhow::bail!("HTTP Content-Length {length} exceeds {limit} byte body limit");
            }
            Self::read_until_len(stream, &mut buf, length).await?;
            buf.split_to(length).to_vec()
        } else {
            Self::read_close_delimited(stream, buf, options).await?
        };

        Ok(Self {
            status,
            etag,
            headers: collected_headers,
            body,
        })
    }

    async fn read_through(
        stream: &mut (impl AsyncRead + Unpin),
        buf: &mut BytesMut,
        delimiter: &[u8],
        cap: usize,
    ) -> anyhow::Result<BytesMut> {
        let mut start = 0;
        loop {
            if let Some(offset) = buf[start..]
                .windows(delimiter.len())
                .position(|w| w == delimiter)
            {
                let len = start + offset + delimiter.len();
                if len <= cap {
                    return Ok(buf.split_to(len));
                }
            }
            if buf.len() >= cap {
                anyhow::bail!("HTTP headers or chunk size line exceeded {cap} bytes");
            }
            start = buf.len().saturating_sub(delimiter.len() - 1);
            if stream.read_buf(buf).await? == 0 {
                anyhow::bail!("unexpected EOF reading HTTP headers or chunk size line");
            }
        }
    }

    async fn read_until_len(
        stream: &mut (impl AsyncRead + Unpin),
        buf: &mut BytesMut,
        length: usize,
    ) -> anyhow::Result<()> {
        while buf.len() < length {
            if stream.read_buf(buf).await? == 0 {
                anyhow::bail!(
                    "unexpected EOF reading HTTP response body (got {} of {length} bytes)",
                    buf.len()
                );
            }
        }
        Ok(())
    }

    async fn read_close_delimited(
        stream: &mut (impl AsyncRead + Unpin),
        mut buf: BytesMut,
        options: HttpOptions,
    ) -> anyhow::Result<Vec<u8>> {
        let limit = options.max_response_body_bytes;
        loop {
            if buf.len() > limit {
                anyhow::bail!("HTTP response body exceeded {limit} bytes");
            }
            match stream.read_buf(&mut buf).await {
                Ok(0) => return Ok(buf.to_vec()),
                Ok(_) => {}
                Err(error)
                    if options.allow_unclean_eof
                        && error.kind() == io::ErrorKind::UnexpectedEof
                        && !buf.is_empty() =>
                {
                    return Ok(buf.to_vec());
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn read_chunked(
        stream: &mut (impl AsyncRead + Unpin),
        buf: &mut BytesMut,
        limit: usize,
    ) -> anyhow::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let line = Self::read_through(stream, buf, b"\r\n", MAX_HEADER_BYTES).await?;
            let line = std::str::from_utf8(&line[..line.len() - 2])?;
            // Matches a hexadecimal size with optional whitespace and extensions, such as
            // `1a`, ` 1a `, and `ff;ext=1`.
            let (_, hex) = lazy_regex::regex_captures!(r"^\s*([\da-fA-F]+)\s*(?:;.*)?$", line)
                .ok_or_else(|| anyhow::anyhow!("invalid HTTP chunk size {line:?}"))?;
            let size = usize::from_str_radix(hex, 16)
                .map_err(|error| anyhow::anyhow!("invalid HTTP chunk size {hex:?}: {error}"))?;
            if size == 0 {
                return Ok(body);
            }
            if size > limit - body.len() {
                anyhow::bail!("chunked HTTP response exceeded {limit} byte body limit");
            }
            let framed = size
                .checked_add(2)
                .ok_or_else(|| anyhow::anyhow!("HTTP chunk length overflow"))?;
            Self::read_until_len(stream, buf, framed).await?;
            if &buf[size..framed] != b"\r\n" {
                anyhow::bail!("malformed HTTP chunk trailer");
            }
            body.extend_from_slice(&buf[..size]);
            buf.advance(framed);
        }
    }

    fn header_slice<'a>(headers: &[httparse::Header<'a>], name: &str) -> Option<&'a str> {
        let header = headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))?;
        std::str::from_utf8(header.value).ok().map(str::trim)
    }

    fn is_chunked(headers: &[httparse::Header<'_>]) -> bool {
        let Some(value) = Self::header_slice(headers, "transfer-encoding") else {
            return false;
        };
        // Matches a final chunked token, such as `Chunked` or `gzip, chunked`.
        lazy_regex::regex_is_match!(r"(?i)(?:^|,)\s*chunked\s*$", value)
    }

    fn content_length(headers: &[httparse::Header<'_>]) -> anyhow::Result<Option<usize>> {
        let Some(header) = headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case("content-length"))
        else {
            return Ok(None);
        };
        let value = std::str::from_utf8(header.value)?.trim();
        let length = value
            .parse()
            .map_err(|error| anyhow::anyhow!("parse HTTP Content-Length {value:?}: {error}"))?;
        Ok(Some(length))
    }
}

#[cfg(test)]
mod tests;
