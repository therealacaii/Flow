#!/usr/bin/env python3
"""Assemble the macOS-only adapter from reviewed portions of a pinned source archive."""
import hashlib
import io
from pathlib import Path
import shutil
import sys
import tarfile


REVISION = "029c0b30bcd4d27875eeaa6c08f54dc1c919fc01"
ARCHIVE_SHA256 = "1e81912de9ca6e9017b5779680b9dbfdd596fc91b691f6bedb0b9e3039f5ee63"
HERE = Path(__file__).resolve().parent


def section(text, start, end):
    a = text.index(start)
    b = text.index(end, a + len(start))
    return text[a:b]


def change(text, before, after):
    if text.count(before) != 1:
        raise ValueError("unexpected upstream source; review the adapter")
    return text.replace(before, after)


def protected_source(text):
    # Keep upstream transport and its socketpair tests. Only the authenticated
    # extension may open connections to the per-session listener.
    text = change(text, "use tokio::io::{AsyncReadExt, AsyncWriteExt};",
                  "use tokio::io::AsyncWriteExt;\n#[cfg(test)] use tokio::io::AsyncReadExt;")
    text = change(text, 'let listener_addr = format!("/tmp/mitmproxy-{}", std::process::id());\n'
                  '        let listener = UnixListener::bind(&listener_addr)?;',
                  'let (directory, listener, listener_addr) = crate::peer::listener()?;')
    text = change(text, section(text, '        log::debug!("Waiting for control channel...',
                                "        let (conf_tx, conf_rx)"),
                  "        let (control_channel, sender) = crate::peer::control(&listener).await?;\n")
    text = change(text, "                control_channel,\n                listener,",
                  "                control_channel,\n                listener,\n"
                  "                sender,\n                _directory: directory,")
    text = change(text, "    listener: UnixListener,",
                  "    listener: UnixListener,\n    sender: crate::peer::Peer,\n    _directory: tempfile::TempDir,")
    text = change(text, "                        Ok((stream, _)) => {",
                  "                        Ok((stream, _)) => {\n"
                  "                            if !self.sender.matches(&stream) { continue; }")
    text = change(text, "type Data = UnboundedSender<InterceptConf>;", "type Data = crate::submission::Selection;")
    text = change(text, "use crate::intercept_conf::InterceptConf;", "")
    text = change(text, "use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};",
                  "use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};\n"
                  "#[cfg(test)] use tokio::sync::mpsc::UnboundedSender;")
    text = change(text, "let (conf_tx, conf_rx) = unbounded_channel();",
                  "let (conf_tx, conf_rx) = crate::submission::channel();")
    text = change(text, "conf_rx: UnboundedReceiver<InterceptConf>,",
                  "conf_rx: tokio::sync::mpsc::Receiver<crate::submission::Submission>,")
    text = change(text, "let msg = ipc::InterceptConf::from(conf).encode_to_vec();",
                  "let msg = ipc::InterceptConf::from(conf.selection).encode_to_vec();")
    text = change(text, 'context("Failed to write to control channel")?;',
                  'context("Failed to write to control channel")?;\n                    let _ = conf.written.send(());')
    text = change(text, section(text, "            let len = self\n", "            NewFlow::decode("),
                  "            let buf = crate::peer::handshake(&mut self.stream).await?;\n")
    text = change(text, "Framed::new(self.stream, LengthDelimitedCodec::new())",
                  "LengthDelimitedCodec::builder().max_frame_length(128 * 1024).new_framed(self.stream)")
    text = change(text, "control_channel.send(Bytes::from(msg)).await.context(",
                  "timeout(Duration::from_secs(5), control_channel.send(Bytes::from(msg))).await?.context(")
    text = change(text, 'let remote = flow.remote_address.expect("no remote address");',
                  'let remote = flow.remote_address.context("no remote address")?;\n'
                  '        anyhow::ensure!(!remote.host.is_empty() && (1..=65535).contains(&remote.port));')
    text = change(text, "                        SocketAddr::try_from(dst_addr)",
                  "                        anyhow::ensure!((1..=65535).contains(&dst_addr.port));\n"
                  "                        SocketAddr::try_from(dst_addr)")
    # Do not keep the Redirector app's stdout or stderr in the service.
    text = change(text, section(text, "            .stdin(Stdio::piped())", "    Ok(())\n}"),
                  """            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status().await?;
    anyhow::ensure!(redirector_process.success(), "redirector launch failed");
""")
    return text


def server(text):
    text = change(text, "use mitmproxy::shutdown::shutdown_task;", "use mitmproxy::submission::Completion;")
    text = change(text, "shutdown_done: shutdown::Receiver,", "shutdown_done: Completion,")
    text = change(text, "let mut receiver = self.shutdown_done.clone();", "let receiver = self.shutdown_done.clone();")
    text = change(text, "receiver.recv().await;", "receiver.wait().await?;")
    return change(text, "let (shutdown_done_tx, shutdown_done_rx) = shutdown::channel();\n"
                  "        tokio::spawn(shutdown_task(tasks, shutdown_done_tx));",
                  "let shutdown_done_rx = Completion::start(tasks);")


def local_redirector(text):
    text = section(text, "use mitmproxy::intercept_conf", "    #[cfg(windows)]\n    {")
    text = change(text, "use tokio::sync::mpsc;", "use mitmproxy::submission::Selection;")
    text = text.replace("mpsc::UnboundedSender<InterceptConf>", "Selection")
    text = change(text, section(text, "        self.spec = spec;", "    /// Close the OS proxy server."),
                  """        self.conf_tx.submit(conf)?;
        self.spec = spec;
        Ok(())
    }

    /// Wait for a write to the authenticated socket. The provider has no
    /// application-level acknowledgement of the new selection.
    fn wait_submitted<'p>(&mut self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let receipt = self.conf_tx.receipt().ok_or_else(|| PyValueError::new_err("no submission"))?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            receipt.await.map_err(|_| pyo3::exceptions::PyOSError::new_err("control write failed"))?;
            Ok(())
        })
    }

""")
    return text + """    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let (server, conf_tx) = Server::init(MacosConf, handle_tcp_stream, handle_udp_stream).await?;
        Ok(LocalRedirector::new(server, conf_tx))
    })
}
"""


def assemble(archive, dest):
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("mitmproxy-rs source checksum mismatch")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        def read(name):
            entry = tar.getmember(f"mitmproxy_rs-{REVISION}/{name}")
            if not entry.isfile() or not 0 < entry.size <= 1024 * 1024:
                raise ValueError("unexpected source entry")
            return tar.extractfile(entry).read().decode("utf-8")

        # Only names selected here are copied. The upstream workspace has
        # unrelated installers, symlinks, packet sources and tools.
        files = {"LICENSE": read("LICENSE")}
        for name in ("intercept_conf.rs", "ipc/mod.rs", "ipc/mitmproxy_ipc.rs", "shutdown.rs"):
            files["capture/src/" + name] = read("src/" + name)
        for name in ("task.rs", "stream.rs"):
            files["bridge/" + name] = read("mitmproxy-rs/src/" + name)
        files["bridge/server/base.rs"] = server(read("mitmproxy-rs/src/server/base.rs"))
        messages = read("src/messages.rs")
        files["capture/src/messages.rs"] = (
            "use std::{fmt,net::SocketAddr};\nuse tokio::sync::{mpsc,oneshot};\n"
            + section(messages, "#[derive(Debug, Clone)]\npub enum TunnelInfo", "/// Events that are sent by WireGuard")
            + section(messages, "pub struct ConnectionIdGenerator", "/// Generic IPv4/IPv6 packet type"))
        files["capture/src/network/udp.rs"] = (
            "use std::collections::VecDeque;\nuse tokio::sync::oneshot;\n"
            + section(read("src/network/udp.rs"), "#[derive(Default)]\npub struct ConnectionState",
                      "pub const UDP_TIMEOUT"))
        files["capture/src/packet_sources/mod.rs"] = (
            "use crate::{messages::{TransportCommand, TransportEvent}, shutdown};\n"
            "use anyhow::Result;\nuse tokio::sync::mpsc;\npub mod macos;\n"
            + section(read("src/packet_sources/mod.rs"), "pub trait PacketSourceConf", "pub const IPC_BUF_SIZE"))
        files["capture/src/packet_sources/macos.rs"] = protected_source(read("src/packet_sources/macos.rs"))
        files["bridge/util.rs"] = (
            "use std::net::SocketAddr;\nuse tokio::sync::mpsc;\n"
            "use pyo3::{prelude::*, IntoPyObjectExt, exceptions::PyOSError};\n"
            + section(read("mitmproxy-rs/src/util.rs"), "pub fn socketaddr_to_py", "/// Convert I/O errors"))
        # The signed extension is installed only by the checked service.py path.
        local = read("mitmproxy-rs/src/server/local_redirector.rs")
        files["bridge/server/local_redirector.rs"] = local_redirector(local)

    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in ("Cargo.toml", "Cargo.lock", "bridge/lib.rs", "bridge/__init__.py",
                 "capture/Cargo.toml", "capture/build.rs", "capture/peer.c",
                 "capture/src/lib.rs", "capture/src/peer.rs", "capture/src/submission.rs"):
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / name, dest / name)
    for name, text in files.items():
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        (dest / name).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    assemble(Path(sys.argv[1]), Path(sys.argv[2]))
