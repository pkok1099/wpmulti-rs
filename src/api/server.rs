//! Embedded asynchronous HTTP Admin REST API server.
//!
//! The Admin API is served over a Unix socket only (mode 0600, owned
//! by the daemon's UID): the socket file itself is the authentication,
//! so no bearer token exists. TCP support was removed — see
//! `AdminServer::new`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::api::routes::{HttpResponse, handle_admin_request, parse_http_request};
use crate::core::TunnelManager;

/// What [`AdminServer::start`] bound: the Unix socket path, when one
/// was configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminListenInfo {
    pub socket: Option<PathBuf>,
}

/// Embedded HTTP Admin REST API server.
///
/// Serves over the daemon's Unix socket only. There is no TCP
/// listener and no token: only the daemon's UID can connect to the
/// socket file (mode 0600).
#[derive(Debug)]
pub struct AdminServer {
    socket_path: Option<PathBuf>,
    manager: Arc<TunnelManager>,
    start_time: Instant,
    shutdown_tx: watch::Sender<bool>,
    drain_timeout_ms: Arc<AtomicU64>,
    task_handle: Mutex<Option<JoinHandle<()>>>,
}

impl AdminServer {
    /// Construct a new [`AdminServer`].
    ///
    /// `socket_path` is the Unix socket path (`None` means no socket
    /// listener, so [`AdminServer::start`] serves nothing).
    pub fn new(socket_path: Option<PathBuf>, manager: Arc<TunnelManager>) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            socket_path,
            manager,
            start_time: Instant::now(),
            shutdown_tx,
            drain_timeout_ms: Arc::new(AtomicU64::new(500)),
            task_handle: Mutex::new(None),
        }
    }

    /// The configured Unix socket path, if any.
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Start listening and accepting incoming administrative HTTP connections.
    /// Returns what was bound.
    pub async fn start(&self) -> Result<AdminListenInfo, std::io::Error> {
        if self.task_handle.lock().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "AdminServer is already running",
            ));
        }
        let _ = self.shutdown_tx.send(false);

        #[cfg(unix)]
        let unix_listener = match &self.socket_path {
            Some(path) => Some(bind_admin_unix_socket(path).await?),
            None => None,
        };
        #[cfg(not(unix))]
        if self.socket_path.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Unix socket Admin API is not supported on this platform",
            ));
        }
        #[cfg(not(unix))]
        let unix_listener: Option<()> = None;

        let manager = Arc::clone(&self.manager);
        let start_time = self.start_time;
        let drain_timeout_ms = Arc::clone(&self.drain_timeout_ms);
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        let task = tokio::spawn(async move {
            let acceptor = AdminClientAcceptor {
                conn_sem: Arc::new(tokio::sync::Semaphore::new(MAX_ADMIN_CONNS_GENERAL)),
                reserve_sem: Arc::new(tokio::sync::Semaphore::new(ADMIN_RESERVED_CONNS)),
                manager,
                start_time,
            };
            let mut client_tasks = tokio::task::JoinSet::new();

            loop {
                while let Some(res) = client_tasks.try_join_next() {
                    if let Err(e) = res {
                        tracing::warn!("Admin client task failed: {e}");
                    }
                }

                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = accept_either(unix_listener.as_ref()) => {
                        match res {
                            #[cfg(unix)]
                            Ok(AcceptedAdminConn::Unix(stream)) => {
                                acceptor.spawn_client(&mut client_tasks, stream);
                            }
                            Err(e) => {
                                if !handle_accept_error(&e).await {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            #[cfg(unix)]
            drop(unix_listener);
            let drain_dur = Duration::from_millis(drain_timeout_ms.load(Ordering::Relaxed));
            drain_admin_client_tasks(&mut client_tasks, drain_dur).await;
        });

        *self.task_handle.lock() = Some(task);
        Ok(AdminListenInfo {
            socket: self.socket_path.clone(),
        })
    }

    /// Signal the Admin API server to immediately stop accepting new connections.
    pub fn begin_shutdown(&self, drain_timeout: Duration) {
        let ms = drain_timeout.as_millis().min(u128::from(u64::MAX)) as u64;
        self.drain_timeout_ms.store(ms, Ordering::Relaxed);
        let _ = self.shutdown_tx.send(true);
    }

    /// Wait up to `drain_timeout` for in-flight Admin API requests to complete,
    /// then abort any remaining handlers.
    pub async fn drain(&self, drain_timeout: Duration) {
        let handle = self.task_handle.lock().take();
        if let Some(mut h) = handle
            && tokio::time::timeout(drain_timeout + Duration::from_millis(250), &mut h)
                .await
                .is_err()
        {
            h.abort();
            let _ = h.await;
        }
    }

    /// Gracefully stop the administrative HTTP server.
    pub async fn stop(&self) {
        let drain_timeout = Duration::from_millis(500);
        self.begin_shutdown(drain_timeout);
        self.drain(drain_timeout).await;
    }
}

/// Bind the Admin API Unix socket at `path`, creating parent
/// directories as needed and leaving the socket file mode 0600.
///
/// A socket file left by a previous daemon is stale and removed — but
/// only after proving no live daemon owns it: if a connect to the
/// existing path succeeds, another daemon is serving there and this
/// bind fails instead of hijacking its socket. The file is
/// deliberately not removed on shutdown: a later daemon would remove
/// a stale file anyway, and removing on stop could delete a new
/// daemon's socket if one bound the path in between.
#[cfg(unix)]
async fn bind_admin_unix_socket(path: &Path) -> Result<UnixListener, std::io::Error> {
    // Liveness probe: a connect that succeeds means a live daemon
    // owns this path. A connect failure (refused / no such file) or a
    // timeout means nothing is serving there.
    let probe = tokio::time::timeout(Duration::from_millis(200), UnixStream::connect(path)).await;
    if matches!(probe, Ok(Ok(_))) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!(
                "Admin socket {} is already in use by a running daemon",
                path.display()
            ),
        ));
    }
    if path.exists() {
        tokio::fs::remove_file(path).await.map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "failed to remove stale Admin socket {}: {e}",
                    path.display()
                ),
            )
        })?;
    }
    let parent_dir: &Path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(parent_dir).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "failed to create Admin socket directory {}: {e}",
                parent_dir.display()
            ),
        )
    })?;
    // Bind inside a fresh owner-only (0700) staging directory, chmod the
    // socket to 0600 there, then move it into place. Binding the final path
    // directly and chmodding afterwards left a window where the socket was
    // reachable by other local users (audit run-1, admin socket mode race).
    let staging = parent_dir.join(format!(
        ".wpmulti-admin-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&staging).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "failed to create Admin socket staging directory {}: {e}",
                staging.display()
            ),
        )
    })?;
    let _ = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700));
    let staged_socket = staging.join("admin.sock");
    let listener = match UnixListener::bind(&staged_socket) {
        Ok(listener) => listener,
        Err(e) => {
            let _ = std::fs::remove_dir(&staging);
            return Err(std::io::Error::new(
                e.kind(),
                format!("failed to bind Admin socket {}: {e}", path.display()),
            ));
        }
    };
    if let Err(e) = std::fs::set_permissions(&staged_socket, std::fs::Permissions::from_mode(0o600))
    {
        drop(listener);
        let _ = std::fs::remove_dir_all(&staging);
        return Err(std::io::Error::new(
            e.kind(),
            format!(
                "failed to set Admin socket permissions {}: {e}",
                path.display()
            ),
        ));
    }
    if let Err(e) = std::fs::rename(&staged_socket, path) {
        drop(listener);
        let _ = std::fs::remove_dir_all(&staging);
        return Err(std::io::Error::new(
            e.kind(),
            format!("failed to move Admin socket to {}: {e}", path.display()),
        ));
    }
    let _ = std::fs::remove_dir(&staging);
    Ok(listener)
}

/// Accept one Unix socket connection, or pend forever when no socket
/// listener is configured.
#[cfg(unix)]
async fn accept_unix(
    listener: Option<&UnixListener>,
) -> std::io::Result<(UnixStream, tokio::net::unix::SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// One accepted Admin API connection: a Unix socket connection
/// (Unix only). The accept loop selects on a single `accept_either`
/// future because `tokio::select!` does not accept `#[cfg]` on its arms.
enum AcceptedAdminConn {
    #[cfg(unix)]
    Unix(UnixStream),
}

/// Accept the next Admin API connection from the Unix socket listener.
/// Pends forever when no listener is configured, so a socket-less
/// server works unchanged.
#[cfg(unix)]
async fn accept_either(unix: Option<&UnixListener>) -> std::io::Result<AcceptedAdminConn> {
    accept_unix(unix)
        .await
        .map(|(stream, _peer_addr)| AcceptedAdminConn::Unix(stream))
}

#[cfg(not(unix))]
async fn accept_either(_unix: Option<&()>) -> std::io::Result<AcceptedAdminConn> {
    std::future::pending().await
}

/// Handle one accept error: `true` keeps serving (after a short
/// backoff for transient errors), `false` stops the server.
async fn handle_accept_error(e: &std::io::Error) -> bool {
    let is_transient = matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ECONNABORTED | libc::EINTR)
    ) || e.kind() == std::io::ErrorKind::ConnectionAborted
        || e.kind() == std::io::ErrorKind::Interrupted;

    if is_transient {
        tracing::warn!("Transient Admin HTTP accept error: {e}; backing off");
        tokio::time::sleep(Duration::from_millis(50)).await;
        true
    } else {
        tracing::debug!("Admin HTTP accept error: {e:?}");
        false
    }
}

/// Shared state for admitting and spawning Admin API client tasks.
struct AdminClientAcceptor {
    conn_sem: Arc<tokio::sync::Semaphore>,
    reserve_sem: Arc<tokio::sync::Semaphore>,
    manager: Arc<TunnelManager>,
    start_time: Instant,
}

impl AdminClientAcceptor {
    /// Admit one accepted connection and spawn its handler task.
    /// A connection the admission limits reject is dropped silently.
    fn spawn_client<S>(&self, client_tasks: &mut tokio::task::JoinSet<()>, stream: S)
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    {
        let Some(permit) = try_admit_admin_connection(&self.conn_sem, &self.reserve_sem) else {
            drop(stream);
            return;
        };
        let manager = Arc::clone(&self.manager);
        let start_time = self.start_time;
        client_tasks.spawn(async move {
            let _permit = permit;
            handle_client_connection(stream, manager, start_time).await;
        });
    }
}

/// Maximum time allowed to read a single HTTP request from an Admin API client.
const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time allowed to write an HTTP response to an Admin API client.
const ADMIN_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time allowed for one 1 KiB read chunk while reading an Admin
/// request: a peer must make progress at least this often, so a Slowloris
/// peer trickling one byte at a time cannot hold a slot for the whole
/// `ADMIN_READ_TIMEOUT` (audit run-1,
/// `admin-http-parse:slowloris-connection-slot-exhaustion`). The outer
/// 10 s timeout remains as the absolute bound for the whole request.
const ADMIN_READ_CHUNK_TIMEOUT: Duration = Duration::from_secs(2);
/// Global Admin slot budget (64): 56 general slots, plus 8 reserved
/// slots a connection falls back to when the general pool is full, so
/// a legitimate request stays servable while slow peers hold the
/// general pool (audit run-3, `admin-slot-exhaustion`). The reserve
/// stays free until it is actually needed.
const MAX_ADMIN_CONNS: usize = 64;
const ADMIN_RESERVED_CONNS: usize = 8;
const MAX_ADMIN_CONNS_GENERAL: usize = MAX_ADMIN_CONNS - ADMIN_RESERVED_CONNS;

/// Admit one Admin connection: a global slot — the general pool, or
/// the reserved pool when the general pool is full. Returns the global
/// permit, held by the spawned client task; `None` (after logging
/// which limit hit) when both pools are full and the connection must
/// be dropped.
fn try_admit_admin_connection(
    conn_sem: &Arc<tokio::sync::Semaphore>,
    reserve_sem: &Arc<tokio::sync::Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let permit = Arc::clone(conn_sem)
        .try_acquire_owned()
        .ok()
        .or_else(|| Arc::clone(reserve_sem).try_acquire_owned().ok());
    permit.or_else(|| {
        tracing::warn!(
            "Admin server connection limit ({MAX_ADMIN_CONNS}) reached; dropping connection"
        );
        None
    })
}

/// Wait up to `drain_dur` for in-flight Admin client tasks to finish,
/// then abort any that remain.
async fn drain_admin_client_tasks(
    client_tasks: &mut tokio::task::JoinSet<()>,
    drain_dur: Duration,
) {
    if !client_tasks.is_empty() && !drain_dur.is_zero() {
        let deadline = tokio::time::Instant::now() + drain_dur;
        while !client_tasks.is_empty() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, client_tasks.join_next()).await {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }

    client_tasks.abort_all();
    while client_tasks.join_next().await.is_some() {}
}

/// Handle a single incoming HTTP connection.
fn parse_request_content_length(header_bytes: &[u8]) -> Result<usize, HttpResponse> {
    let Ok(header_str) = std::str::from_utf8(header_bytes) else {
        return Err(HttpResponse::bad_request("Invalid UTF-8 in headers"));
    };
    let mut parsed_len: Option<usize> = None;
    for (idx, line) in header_str.split("\r\n").enumerate() {
        if line.contains(['\r', '\n', '\0']) {
            return Err(HttpResponse::bad_request(
                "Invalid control character in headers",
            ));
        }
        if idx == 0 || line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpResponse::bad_request("Malformed HTTP header line"));
        };
        if k.is_empty() || k.chars().any(char::is_whitespace) {
            return Err(HttpResponse::bad_request("Invalid HTTP header name"));
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpResponse::bad_request("Transfer-Encoding not supported"));
        }
        if k.eq_ignore_ascii_case("content-length") {
            let val_trim = v.trim();
            if val_trim.is_empty() || !val_trim.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpResponse::bad_request("Invalid Content-Length"));
            }
            let Ok(len) = val_trim.parse::<usize>() else {
                return Err(HttpResponse::payload_too_large("Content-Length overflow"));
            };
            if parsed_len.is_some() {
                return Err(HttpResponse::bad_request("Duplicate Content-Length"));
            }
            parsed_len = Some(len);
        }
    }
    Ok(parsed_len.unwrap_or(0))
}

/// Read one chunk with a progress deadline: the peer must deliver each
/// chunk within `ADMIN_READ_CHUNK_TIMEOUT`, so a Slowloris peer cannot
/// hold a connection slot by trickling bytes (audit run-1,
/// `admin-http-parse:slowloris-connection-slot-exhaustion`).
async fn read_admin_chunk<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> Result<usize, ()> {
    match tokio::time::timeout(ADMIN_READ_CHUNK_TIMEOUT, stream.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

async fn read_admin_request_bytes<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, ()> {
    const MAX_ADMIN_HEADER_BYTES: usize = 65536;

    let mut buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 1024];

    loop {
        let prev_len = buf.len();
        let n = match read_admin_chunk(stream, &mut temp).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(()) => return Err(()),
        };
        if let Some(chunk) = temp.get(..n) {
            buf.extend_from_slice(chunk);
        }

        if let Some(pos) = find_header_end(&buf, prev_len) {
            return read_admin_request_body(stream, buf, pos).await;
        }

        if buf.len() > MAX_ADMIN_HEADER_BYTES {
            send_admin_error(
                stream,
                HttpResponse::bad_request("Request header too large"),
            )
            .await;
            return Err(());
        }
    }
    Ok(buf)
}

/// Locate the end of the HTTP header (`\r\n\r\n`) in `buf`, if fully received.
fn find_header_end(buf: &[u8], prev_len: usize) -> Option<usize> {
    let search_start = prev_len.saturating_sub(3);
    buf.get(search_start..)
        .and_then(|tail| tail.windows(4).position(|w| w == b"\r\n\r\n"))
        .map(|rel_pos| search_start + rel_pos)
}

/// Write an error response to the admin client (best effort).
async fn send_admin_error<S: AsyncWriteExt + Unpin>(stream: &mut S, resp: HttpResponse) {
    let _ = stream.write_all(&resp.to_bytes()).await;
}

/// Validate the header and read the remaining body bytes for a request whose
/// header ends at `pos`; `buf` already holds the bytes read so far.
async fn read_admin_request_body<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    pos: usize,
) -> Result<Vec<u8>, ()> {
    const MAX_ADMIN_HEADER_BYTES: usize = 65536;
    const MAX_ADMIN_BODY_BYTES: usize = 65536;
    const MAX_ADMIN_TOTAL_BYTES: usize = MAX_ADMIN_HEADER_BYTES + MAX_ADMIN_BODY_BYTES;

    let mut temp = [0u8; 1024];

    if pos + 4 > MAX_ADMIN_HEADER_BYTES {
        send_admin_error(
            stream,
            HttpResponse::bad_request("Request header too large"),
        )
        .await;
        return Err(());
    }
    let header_bytes = buf.get(..pos).unwrap_or_default();
    let content_len = match parse_request_content_length(header_bytes) {
        Ok(len) => len,
        Err(resp) => {
            send_admin_error(stream, resp).await;
            return Err(());
        }
    };

    if content_len > MAX_ADMIN_BODY_BYTES {
        send_admin_error(
            stream,
            HttpResponse::payload_too_large("Request body too large (max 64 KiB)"),
        )
        .await;
        return Err(());
    }

    let required_total = pos + 4 + content_len;
    if required_total > MAX_ADMIN_TOTAL_BYTES {
        send_admin_error(stream, HttpResponse::payload_too_large("Request too large")).await;
        return Err(());
    }

    while buf.len() < required_total {
        let n = match read_admin_chunk(stream, &mut temp).await {
            Ok(0) => {
                send_admin_error(stream, HttpResponse::bad_request("Truncated request body")).await;
                return Err(());
            }
            Ok(n) => n,
            Err(()) => return Err(()),
        };
        if let Some(chunk) = temp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if buf.len() > MAX_ADMIN_TOTAL_BYTES {
            send_admin_error(stream, HttpResponse::payload_too_large("Request too large")).await;
            return Err(());
        }
    }
    buf.truncate(required_total);
    Ok(buf)
}

async fn handle_client_connection<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut stream: S,
    manager: Arc<TunnelManager>,
    start_time: Instant,
) {
    // Read headers until \r\n\r\n with overall read timeout (Slowloris protection)
    let buf = match tokio::time::timeout(ADMIN_READ_TIMEOUT, read_admin_request_bytes(&mut stream))
        .await
    {
        Ok(Ok(buf)) => buf,
        Ok(Err(())) => return,
        Err(_) => {
            let resp = HttpResponse::bad_request("Request read timed out");
            let _ = stream.write_all(&resp.to_bytes()).await;
            let _ = stream.flush().await;
            return;
        }
    };

    if buf.is_empty() {
        return;
    }

    let uptime_secs = start_time.elapsed().as_secs();

    // Every connection arrives over the Unix socket (mode 0600,
    // daemon's UID): the socket file itself is the authentication,
    // so there is no token gate here.
    let response = match parse_http_request(&buf) {
        Ok(req) => handle_admin_request(&req, &manager, uptime_secs).await,
        Err(e) => HttpResponse::bad_request(&e),
    };

    let resp_bytes = response.to_bytes();
    let _ = tokio::time::timeout(ADMIN_WRITE_TIMEOUT, async {
        stream.write_all(&resp_bytes).await?;
        stream.flush().await
    })
    .await;
}
