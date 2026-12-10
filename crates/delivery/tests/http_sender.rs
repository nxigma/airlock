use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use delivery::{Envelope, EnvelopeSender, HttpEnvelopeSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A receiver that answers every request with a redirect to itself.
async fn redirecting_server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/webhooks/relay", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));

    let counter = hits.clone();
    let location = url.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 4096];
            let _ = socket.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    (url, hits)
}

#[tokio::test]
async fn does_not_follow_redirects() {
    let (url, hits) = redirecting_server().await;
    let sender = HttpEnvelopeSender::new(url).unwrap();
    let envelope = Envelope {
        id: "evt-1",
        timestamp: 1_700_000_000,
        signature: "v1,abc",
        body: b"{}",
    };

    let status = sender.send(&envelope).await.unwrap();

    assert_eq!(status, 302);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        domain::classify_status(status),
        domain::DeliveryOutcome::Dead
    );
}
