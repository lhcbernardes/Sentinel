//! Connection limits for the panel. Every open connection holds a file, and
//! the traps, the firewall and the database need files too: without a limit one
//! device could silence all of them by leaving connections open.
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::serve::Listener;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};

const MAX_CONNECTIONS: usize = 512;
const MAX_PER_SOURCE: usize = 32;
/// The last places go only to sources with few connections, so a handful of
/// addresses cannot take them all and lock the administrator out.
const RESERVED: usize = 128;
const FEW: usize = 4;
/// Live screens send a beat every 15 seconds, so they never reach this.
const IDLE_LIMIT: Duration = Duration::from_secs(120);

#[derive(Default)]
struct Open {
    total: usize,
    by_source: HashMap<String, usize>,
}

pub struct LimitedListener {
    inner: TcpListener,
    open: Arc<Mutex<Open>>,
    /// Everyone shares the address of the proxy: only the total applies to it.
    proxy: Option<IpAddr>,
    idle: Duration,
}

impl LimitedListener {
    pub fn new(inner: TcpListener, proxy: Option<IpAddr>) -> Self {
        Self {
            inner,
            open: Arc::default(),
            proxy,
            idle: IDLE_LIMIT,
        }
    }

    fn take_slot(&self, ip: IpAddr) -> Option<Slot> {
        let source = crate::auth::attempt_source(ip);
        let mut open = self.open.lock();
        let used = open.by_source.get(&source).copied().unwrap_or(0);
        let over = used >= MAX_PER_SOURCE && self.proxy != Some(ip.to_canonical());
        let reserved_only = open.total >= MAX_CONNECTIONS - RESERVED && used >= FEW;
        if open.total >= MAX_CONNECTIONS || over || reserved_only {
            return None;
        }
        open.total += 1;
        open.by_source.insert(source.clone(), used + 1);
        Some(Slot {
            open: self.open.clone(),
            source,
        })
    }
}

impl Listener for LimitedListener {
    type Io = LimitedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = Listener::accept(&mut self.inner).await;
            // Over a limit the connection is simply dropped.
            if let Some(slot) = self.take_slot(addr.ip()) {
                let io = LimitedStream {
                    stream,
                    timer: Box::pin(tokio::time::sleep(self.idle)),
                    idle: self.idle,
                    _slot: slot,
                };
                return (io, addr);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Gives the place back when the connection ends, however it ends.
struct Slot {
    open: Arc<Mutex<Open>>,
    source: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.open.lock();
        open.total -= 1;
        if let Some(n) = open.by_source.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                open.by_source.remove(&self.source);
            }
        }
    }
}

/// Connection that ends by itself after a time with nothing sent or received.
pub struct LimitedStream {
    stream: TcpStream,
    timer: Pin<Box<Sleep>>,
    idle: Duration,
    _slot: Slot,
}

impl LimitedStream {
    /// Any progress restarts the count; waiting past the limit is an error.
    fn watch<T>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if r.is_ready() {
            self.timer.as_mut().reset(Instant::now() + self.idle);
            return r;
        }
        ready!(self.timer.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.watch(cx, r)
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.watch(cx, r)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.watch(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn listener(idle: Duration) -> (LimitedListener, SocketAddr) {
        let mut l = LimitedListener::new(TcpListener::bind("127.0.0.1:0").await.unwrap(), None);
        l.idle = idle;
        let addr = l.local_addr().unwrap();
        (l, addr)
    }

    #[tokio::test]
    async fn one_source_has_a_limit_and_places_return() {
        let (l, _) = listener(IDLE_LIMIT).await;
        let (a, b) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let mut held: Vec<_> = (0..MAX_PER_SOURCE).map(|_| l.take_slot(a)).collect();
        assert!(held.iter().all(Option::is_some));
        assert!(l.take_slot(a).is_none());
        assert!(l.take_slot(b).is_some());
        held.pop();
        assert!(l.take_slot(a).is_some());
        held.clear();
        assert_eq!(l.open.lock().total, 0);
        assert!(l.open.lock().by_source.is_empty());
    }

    #[tokio::test]
    async fn a_few_sources_cannot_take_every_place() {
        let (l, _) = listener(IDLE_LIMIT).await;
        let mut held = Vec::new();
        for i in 0..MAX_CONNECTIONS {
            let ip: IpAddr = format!("192.0.2.{}", i % 50).parse().unwrap();
            held.extend(l.take_slot(ip));
        }
        assert!(l.open.lock().total <= MAX_CONNECTIONS - RESERVED + 50 * FEW);
        assert!(l.take_slot("198.51.100.7".parse().unwrap()).is_some());
    }

    #[tokio::test]
    async fn silent_connections_are_closed_and_active_ones_are_not() {
        let (mut l, addr) = listener(Duration::from_millis(300)).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = l.accept().await;
        let mut byte = [0u8; 1];
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            client.write_all(b"x").await.unwrap();
            server.read_exact(&mut byte).await.unwrap();
        }
        let e = server.read_exact(&mut byte).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}
