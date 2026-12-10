use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use delivery::{Envelope, EnvelopeSender, HttpEnvelopeSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// A receiver that answers every request with `response` and records the raw
/// request head.
async fn server(response: &'static str) -> (String, Arc<AtomicUsize>, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/webhooks/relay", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(Mutex::new(String::new()));

    let (counter, captured) = (hits.clone(), last.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 16 * 1024];
            let read = socket.read(&mut buf).await.unwrap_or(0);
            *captured.lock().await = String::from_utf8_lossy(&buf[..read]).to_lowercase();
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    (url, hits, last)
}

fn envelope<'a>(url: &'a str, original_headers: &'a [(String, String)]) -> Envelope<'a> {
    Envelope {
        url,
        id: "evt-1",
        timestamp: 1_700_000_000,
        signature: "v1,abc",
        body: b"{}",
        traceparent: Some("00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"),
        original_headers,
    }
}

#[tokio::test]
async fn does_not_follow_redirects() {
    let (url, hits, _) = server(
        "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let sender = HttpEnvelopeSender::new();

    let response = sender.send(&envelope(&url, &[])).await.unwrap();

    assert_eq!(response.status, 302);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        domain::classify_status(response.status),
        domain::DeliveryOutcome::Dead
    );
}

#[tokio::test]
async fn parses_retry_after() {
    let (url, _, _) = server(
        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let sender = HttpEnvelopeSender::new();

    let response = sender.send(&envelope(&url, &[])).await.unwrap();

    assert_eq!(response.status, 429);
    assert_eq!(response.retry_after_ms, Some(30_000));
}

#[tokio::test]
async fn sends_relay_headers_trace_and_original_headers() {
    let (url, _, last) =
        server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let sender = HttpEnvelopeSender::new();
    let original = vec![
        (
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
        ("x-signature".to_owned(), "deadbeef".to_owned()),
        // A provider header must not be able to replace the relay's signature.
        ("webhook-signature".to_owned(), "v1,forged".to_owned()),
    ];

    let response = sender.send(&envelope(&url, &original)).await.unwrap();
    assert_eq!(response.status, 200);

    let head = last.lock().await.clone();
    assert!(head.contains("webhook-id: evt-1"), "{head}");
    assert!(head.contains("webhook-signature: v1,abc"), "{head}");
    assert!(
        !head
            .lines()
            .any(|line| line == "webhook-signature: v1,forged"),
        "{head}"
    );
    assert!(
        head.contains("x-relay-original-webhook-signature: v1,forged"),
        "{head}"
    );
    // The client sends a child span of the envelope's traceparent: same
    // trace id and flags, a fresh span id.
    let traceparent = head
        .lines()
        .find_map(|line| line.strip_prefix("traceparent: "))
        .unwrap_or_else(|| panic!("no traceparent in {head}"));
    let parts: Vec<&str> = traceparent.split('-').collect();
    assert_eq!(parts.len(), 4, "{traceparent}");
    assert_eq!(parts[1], "0af7651916cd43dd8448eb211c80319c");
    assert_ne!(parts[2], "00f067aa0ba902b7");
    assert_eq!(parts[2].len(), 16);
    assert_eq!(parts[3], "01");
    assert_eq!(
        head.lines()
            .filter(|line| line.starts_with("traceparent:"))
            .count(),
        1,
        "{head}"
    );
    assert!(
        head.contains("x-relay-original-x-signature: deadbeef"),
        "{head}"
    );
    assert!(
        head.contains("content-type: application/x-www-form-urlencoded"),
        "{head}"
    );
}
