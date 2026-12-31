use anyhow::{Result, ensure};
use std::os::{fd::AsRawFd, unix::fs::PermissionsExt};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};

pub(crate) struct Peer([u32; 8]);

unsafe extern "C" {
    fn flow_capture_token(fd: i32, out: *mut u32) -> bool;
    fn flow_capture_verify(token: *const u32) -> bool;
}

fn token(stream: &UnixStream) -> Option<[u32; 8]> {
    let mut value = [0; 8];
    // SAFETY: peer.c checks the kernel's token length before copying 8 words.
    unsafe { flow_capture_token(stream.as_raw_fd(), value.as_mut_ptr()) }.then_some(value)
}

impl Peer {
    pub fn matches(&self, stream: &UnixStream) -> bool {
        token(stream) == Some(self.0)
    }

    fn verified(stream: &UnixStream) -> Option<Self> {
        let value = token(stream)?;
        // SAFETY: the token is a complete audit_token_t read by the kernel.
        unsafe { flow_capture_verify(value.as_ptr()) }.then_some(Self(value))
    }
}

pub(crate) fn listener() -> Result<(TempDir, UnixListener, String)> {
    let dir = tempfile::Builder::new()
        .prefix("flow-capture-")
        .rand_bytes(18)
        .permissions(std::fs::Permissions::from_mode(0o700))
        // The signed provider's app.swift requires the literal "/tmp/" prefix.
        .tempdir_in("/tmp")?;
    let path = dir.path().join("control");
    let listener = UnixListener::bind(&path)?;
    Ok((dir, listener, path.to_string_lossy().into_owned()))
}

pub(crate) async fn control(listener: &UnixListener) -> Result<(UnixStream, Peer)> {
    let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await??;
    let peer = Peer::verified(&stream).ok_or_else(|| anyhow::anyhow!("unknown redirector"))?;
    Ok((stream, peer))
}

pub(crate) async fn handshake(stream: &mut UnixStream) -> Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let len = stream.read_u32().await? as usize;
        ensure!(
            (1..=65536).contains(&len),
            "invalid redirector handshake length"
        );
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes).await?;
        Ok(bytes)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn private_listener_rejects_an_unsigned_or_differently_signed_client() {
        let (dir, incoming, path) = listener().unwrap();
        assert!(path.starts_with("/tmp/flow-capture-") && path.ends_with("/control"));
        assert_eq!(
            dir.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _client = UnixStream::connect(&path).await.unwrap();
        let (stream, _) = incoming.accept().await.unwrap();
        let who = token(&stream).unwrap();
        assert!(Peer(who).matches(&stream));
        assert!(!Peer([0; 8]).matches(&stream));
        assert!(Peer::verified(&stream).is_none());
        drop(dir);
        assert!(!std::path::Path::new(&path).exists());
    }

    #[tokio::test]
    async fn reject_empty_large_and_incomplete_handshakes() {
        for n in [0, 65537, u32::MAX, 2] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client.write_u32(n).await.unwrap();
            client.write_all(&[1]).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(handshake(&mut server).await.is_err());
        }
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_u32(3).await.unwrap();
        client.write_all(b"abc").await.unwrap();
        assert_eq!(handshake(&mut server).await.unwrap(), b"abc");
    }
}
