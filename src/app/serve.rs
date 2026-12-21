use axum::{Router, body::Body};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, Sleep},
};
use tower::ServiceExt;

use super::health::Health;

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(20);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

// Hyper owns header timing. Socket-level deadlines bound a stalled reader or
// writer even after the application has already produced its response.
struct TimedSocket {
    stream: TcpStream,
    read: Pin<Box<Sleep>>,
    write: Pin<Box<Sleep>>,
    write_deadline: Arc<Mutex<Instant>>,
}
impl TimedSocket {
    fn new(stream: TcpStream, write_deadline: Arc<Mutex<Instant>>) -> Self {
        Self {
            stream,
            read: Box::pin(tokio::time::sleep(IDLE_TIMEOUT)),
            write: Box::pin(tokio::time::sleep(WRITE_TIMEOUT)),
            write_deadline,
        }
    }
    fn write_result<T>(
        &mut self,
        result: Poll<io::Result<T>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            return result;
        }
        let deadline = *self.write_deadline.lock().expect("write deadline");
        if self.write.deadline() != deadline {
            self.write.as_mut().reset(deadline);
        }
        if self.write.as_mut().poll(cx).is_ready() {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response write deadline exceeded",
            )))
        } else {
            Poll::Pending
        }
    }
}

fn progress<T>(
    result: Poll<io::Result<T>>,
    timer: &mut Pin<Box<Sleep>>,
    duration: Duration,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    if result.is_ready() {
        timer.as_mut().reset(Instant::now() + duration);
        return result;
    }
    if timer.as_mut().poll(cx).is_ready() {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "socket deadline exceeded",
        )))
    } else {
        Poll::Pending
    }
}
impl AsyncRead for TimedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        progress(result, &mut self.read, IDLE_TIMEOUT, cx)
    }
}
impl AsyncWrite for TimedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if Instant::now() >= *self.write_deadline.lock().expect("write deadline") {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response write deadline exceeded",
            )));
        }
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.write_result(result, cx)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.write_result(result, cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.write_result(result, cx)
    }
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    router: Router,
    mut drain: watch::Receiver<bool>,
) {
    let write_deadline = Arc::new(Mutex::new(Instant::now() + WRITE_TIMEOUT));
    let deadline = write_deadline.clone();
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        let mut request = request.map(Body::new);
        request.extensions_mut().insert(peer);
        let router = router.clone();
        let deadline = deadline.clone();
        // An interim 100 Continue may be written while the handler reads the
        // body. Reset the response deadline once the final response is ready.
        *deadline.lock().expect("write deadline") = Instant::now() + WRITE_TIMEOUT;
        async move {
            let result = router.oneshot(request).await;
            *deadline.lock().expect("write deadline") = Instant::now() + WRITE_TIMEOUT;
            result
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(32 * 1024);
    let mut conn = std::pin::pin!(builder.serve_connection(
        TokioIo::new(TimedSocket::new(stream, write_deadline)),
        service
    ));
    tokio::select! {
        _ = &mut conn => (),
        _ = async { let _ = drain.wait_for(|value| *value).await; } => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

fn start_connection(
    accepted: io::Result<(TcpStream, SocketAddr)>,
    router: &Router,
    capacity: &Arc<Semaphore>,
    connections: &mut JoinSet<()>,
    stop: &watch::Receiver<bool>,
) -> io::Result<()> {
    let (stream, peer) = accepted?;
    let permit = capacity
        .clone()
        .try_acquire_owned()
        .expect("one acceptor per listener");
    let router = router.clone();
    let stop = stop.clone();
    connections.spawn(async move {
        let _permit = permit;
        connection(stream, peer, router, stop).await;
    });
    Ok(())
}

/// A failed accept (out of file descriptors, a peer that reset during the
/// handshake) must not stop the server: log it and pause briefly, as Go's
/// net/http does, so a descriptor shortage does not spin the loop.
async fn accept_failed(error: io::Error) {
    tracing::warn!(error = %error, "accept failed; retrying");
    tokio::time::sleep(Duration::from_millis(50)).await;
}

pub async fn serve(
    public: TcpListener,
    management: TcpListener,
    main: Router,
    admin: Router,
    health: Health,
    propagation: Duration,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let (stop, receiver) = watch::channel(false);
    // Connections, not requests: idle keep-alive clients hold a slot too, so
    // this is generous (Tomcat's default); MAX_IN_FLIGHT bounds the work.
    let public_slots = Arc::new(Semaphore::new(8192));
    let management_slots = Arc::new(Semaphore::new(32));
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let mut propagation_timer = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    let mut draining = false;
    loop {
        tokio::select! {
            _ = &mut shutdown, if !draining => {
                health.drain();
                draining = true;
                propagation_timer.as_mut().reset(Instant::now() + propagation);
            }
            _ = &mut propagation_timer, if draining => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => (),
            accepted = management.accept(), if management_slots.available_permits() > 0 => {
                if let Err(error) = start_connection(accepted, &admin, &management_slots, &mut connections, &receiver) {
                    accept_failed(error).await;
                }
            }
            accepted = public.accept(), if public_slots.available_permits() > 0 => {
                if let Err(error) = start_connection(accepted, &main, &public_slots, &mut connections, &receiver) {
                    accept_failed(error).await;
                }
            }
        }
    }
    health.drain();
    drop(public);
    drop(management);
    stop.send_replace(true);
    if tokio::time::timeout(DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "graceful drain deadline exceeded",
        ));
    }
    Ok(())
}
