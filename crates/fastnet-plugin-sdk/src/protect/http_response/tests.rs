use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

use super::HttpResponse;
use crate::protect::{HttpOptions, VerifiedTls};

const OPTIONS: HttpOptions = HttpOptions {
    user_agent: "test",
    max_response_body_bytes: 11,
    tls: VerifiedTls::Http11,
    allow_unclean_eof: false,
    public_hosts_only: false,
};

struct UncleanEofStream {
    payload: Vec<u8>,
    offset: usize,
}

impl AsyncRead for UncleanEofStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.payload.len() {
            let remaining = &self.payload[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed without TLS close_notify",
            )))
        }
    }
}

#[tokio::test]
async fn decodes_chunked_content_length_304_and_case_insensitive_headers() -> anyhow::Result<()> {
    let mut raw: &[u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"v1\"\r\nX-Custom:  val \r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let response = HttpResponse::read_from(&mut raw, OPTIONS).await?;
    assert_eq!(response.status, 200);
    assert_eq!(response.etag.as_deref(), Some("\"v1\""));
    assert_eq!(response.header("x-custom"), Some("val"));
    assert_eq!(response.header("X-MISSING"), None);
    assert_eq!(response.body, b"hello world");

    let mut sized: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let sized_resp = HttpResponse::read_from(&mut sized, OPTIONS).await?;
    assert_eq!(sized_resp.body, b"hello");

    let mut not_modified: &[u8] =
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nContent-Length: 99\r\n\r\n";
    let nm_resp = HttpResponse::read_from(&mut not_modified, OPTIONS).await?;
    assert_eq!(nm_resp.status, 304);
    assert_eq!(nm_resp.etag.as_deref(), Some("\"v2\""));
    assert!(nm_resp.body.is_empty());
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_oversize_and_truncated_responses() {
    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let cases: &[(&[u8], &str)] = &[
        (b"zz\r\nhello\r\n0\r\n\r\n", "invalid HTTP chunk size"),
        (b"5\r\nhi", "unexpected EOF reading HTTP response body"),
        (b"5\r\nhelloXX0\r\n\r\n", "malformed HTTP chunk trailer"),
        (
            b"5\r\nhello\r\n7\r\n lovely\r\n0\r\n\r\n",
            "exceeded 11 byte body limit",
        ),
    ];
    for (body, message) in cases {
        let raw = [head.as_slice(), body].concat();
        let error = HttpResponse::read_from(&mut raw.as_slice(), OPTIONS)
            .await
            .expect_err("invalid chunk framing or length");
        assert!(error.to_string().contains(message), "{error}");
    }

    let mut oversize_cl: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n123456789012";
    let oversize_err = HttpResponse::read_from(&mut oversize_cl, OPTIONS)
        .await
        .expect_err("Content-Length exceeding cap must fail");
    assert!(
        oversize_err
            .to_string()
            .contains("exceeds 11 byte body limit"),
        "{oversize_err}"
    );

    let mut truncated_cl: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi";
    let truncated_err = HttpResponse::read_from(&mut truncated_cl, OPTIONS)
        .await
        .expect_err("truncated Content-Length body must fail");
    assert!(
        truncated_err.to_string().contains("unexpected EOF"),
        "{truncated_err}"
    );
}

#[tokio::test]
async fn close_delimited_respects_allow_unclean_eof_option() -> anyhow::Result<()> {
    let raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello".to_vec();

    let mut strict_stream = UncleanEofStream {
        payload: raw.clone(),
        offset: 0,
    };
    let strict_err = HttpResponse::read_from(&mut strict_stream, OPTIONS)
        .await
        .expect_err("strict mode must reject unclean EOF");
    assert!(
        strict_err.to_string().contains("close_notify"),
        "{strict_err}"
    );

    let tolerant = HttpOptions {
        allow_unclean_eof: true,
        ..OPTIONS
    };
    let mut tolerant_stream = UncleanEofStream {
        payload: raw,
        offset: 0,
    };
    let resp = HttpResponse::read_from(&mut tolerant_stream, tolerant).await?;
    assert_eq!(resp.body, b"hello");
    Ok(())
}
