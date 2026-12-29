//! Lightweight async HTTP/1.1 client speaking directly over a Unix Domain Socket
//! (used by `fricapctl` inside KernelSU WebUI to avoid opening any TCP ports).

use anyhow::Result;

#[cfg(unix)]
pub async fn uds_request(
    sock_path: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String)> {
    use anyhow::anyhow;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(sock_path)
        .await
        .map_err(|e| anyhow!("无法连接到 fricapd ({sock_path}): {e}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = body.unwrap_or("").as_bytes().to_vec();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .header("content-type", "application/json");
    if !payload.is_empty() {
        builder = builder.header("content-length", payload.len());
    }
    let req = builder.body(Full::new(Bytes::from(payload)))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(unix)]
pub async fn uds_stream_lines(sock_path: &str, path: &str) -> Result<()> {
    use anyhow::anyhow;
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(sock_path)
        .await
        .map_err(|e| anyhow!("无法连接到 fricapd ({sock_path}): {e}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())?;
    let mut resp = sender.send_request(req).await?;
    let mut stdout = tokio::io::stdout();
    while let Some(frame) = resp.frame().await {
        let frame = frame?;
        if let Some(chunk) = frame.data_ref() {
            stdout.write_all(chunk).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn uds_request(
    _sock_path: &str,
    _method: &str,
    _path: &str,
    _body: Option<&str>,
) -> Result<(u16, String)> {
    Err(anyhow::anyhow!(
        "Unix Domain Socket client is only supported on Android/Unix; use `fricap dev-server` on Windows."
    ))
}

#[cfg(not(unix))]
pub async fn uds_stream_lines(_sock_path: &str, _path: &str) -> Result<()> {
    Err(anyhow::anyhow!(
        "Unix Domain Socket streaming is only supported on Android/Unix."
    ))
}
