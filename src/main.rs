//! Binary entry point: `rustxng [--profile NAME] [--config FILE] [--bind ADDRESS] [--port PORT]`.

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::response::Response;
use futures::StreamExt as _;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use rustxng::aggregator::Searcher;
use rustxng::settings::{Profile, Settings};
use rustxng::version::version_string;
use rustxng::web::{self, AppState};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, watch};

/// Time a client has to send a complete request head, idle keep-alive included.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Connections served at once; further ones wait in the listen backlog.
const MAX_CONNECTIONS: u32 = 1024;

/// Connections one client may hold, so it cannot use up `MAX_CONNECTIONS`.
const MAX_CONNECTIONS_PER_PEER: usize = 128;

/// Longest a client may take no response bytes while some are waiting.
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Slack past `shutdown_grace` before the process is ended outright.
const HARD_EXIT_MARGIN: Duration = Duration::from_secs(2);

/// Time the runtime waits for blocking tasks once the server has stopped.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

const HELP: &str = "rustxng - a Rust rewrite of the SearXNG metasearch engine

USAGE:
    rustxng [OPTIONS]
    rustxng --check-engines [--profile NAME] [--query TEXT] [--timeout SECS] [--json]
    rustxng mcp [--profile NAME] [--config FILE]
                                   Serve MCP tools on stdin/stdout

OPTIONS:
    --profile <NAME>       Built-in provider set (default: standard)
                             standard  keyless providers that allow automated use
                             full      standard + search engines whose terms
                                       forbid automated access (private use only;
                                       read their terms first)
                             clean     local indexes only, no external search;
                                       build them first (--check-config shows
                                       `ready` in its JSON)
    -c, --config <FILE>    Settings file laid over the profile
                           (default: $SEARXNG_SETTINGS_PATH)
    -b, --bind <ADDRESS>   Address to listen on (default: server.bind_address)
    -p, --port <PORT>      Port to listen on (default: server.port)
    --check-config        Validate the settings, build the engines and print
                          whether this instance can search (no socket is opened)
    --check-engines       Ask every enabled engine once and print its health
                          (diagnostic; the exit code stays 0 unless the profile
                          cannot be built). The probe does not use the cache
    --query <TEXT>        Query sent by --check-engines (default: rust)
    --timeout <SECS>      Per-engine deadline for --check-engines (default: 5)
    --json                Print the --check-engines report as JSON
    --check-update        Check the latest official release
    --update              Download, verify and install the latest release
    -v, --version          Print the version
    -h, --help             Print this help

ENVIRONMENT:
    RUSTXNG_PROFILE, SEARXNG_SETTINGS_PATH, SEARXNG_BIND_ADDRESS, SEARXNG_PORT, SEARXNG_SECRET,
    SEARXNG_BASE_URL, SEARXNG_DEBUG, SEARXNG_ENABLE_METRICS, RUST_LOG
";

struct Args {
    mcp: bool,
    check_config: bool,
    check_engines: bool,
    config: Option<PathBuf>,
    profile: Option<Profile>,
    bind: Option<String>,
    port: Option<u16>,
    update: Option<bool>,
    query: Option<String>,
    timeout: Option<f64>,
    json: bool,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        mcp: false,
        check_config: false,
        check_engines: false,
        config: None,
        profile: None,
        bind: None,
        port: None,
        update: None,
        query: None,
        timeout: None,
        json: false,
    };
    let mut argv = std::env::args().skip(1).peekable();
    if argv.peek().map(String::as_str) == Some("mcp") {
        argv.next();
        args.mcp = true;
    }
    while let Some(argument) = argv.next() {
        match argument.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            "--check-config" => args.check_config = true,
            "--check-engines" => args.check_engines = true,
            "--json" => args.json = true,
            "--query" => args.query = Some(argv.next().ok_or("--query needs text")?),
            "--timeout" => {
                let value = argv.next().ok_or("--timeout needs seconds")?;
                args.timeout = Some(value.parse().map_err(|_| "--timeout needs seconds")?);
            }
            "-v" | "--version" => {
                println!("{}", version_string());
                return Ok(None);
            }
            "--update" | "--check-update" => {
                if args.update.is_some() {
                    return Err("choose only one update action".into());
                }
                args.update = Some(argument == "--update");
            }
            "-c" | "--config" => {
                args.config = Some(PathBuf::from(
                    argv.next().ok_or("--config needs a file path")?,
                ));
            }
            "--profile" => {
                args.profile = Some(Profile::parse(
                    &argv.next().ok_or("--profile needs a name")?,
                )?);
            }
            other if other.starts_with("--profile=") => {
                args.profile = Some(Profile::parse(&other["--profile=".len()..])?);
            }
            "-b" | "--bind" => args.bind = Some(argv.next().ok_or("--bind needs an address")?),
            "-p" | "--port" => {
                let value = argv.next().ok_or("--port needs a number")?;
                args.port = Some(value.parse().map_err(|_| "--port needs a number")?);
            }
            other if other.starts_with("--config=") => {
                args.config = Some(PathBuf::from(&other["--config=".len()..]));
            }
            other if other.starts_with("--port=") => {
                args.port = Some(
                    other["--port=".len()..]
                        .parse()
                        .map_err(|_| "--port needs a number")?,
                );
            }
            other if other.starts_with("--query=") => {
                args.query = Some(other["--query=".len()..].to_string());
            }
            other if other.starts_with("--timeout=") => {
                args.timeout = Some(
                    other["--timeout=".len()..]
                        .parse()
                        .map_err(|_| "--timeout needs seconds")?,
                );
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(Some(args))
}

fn init_tracing(debug: bool) {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(if debug {
                    "info,rustxng=debug"
                } else {
                    "info"
                })
            }),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
}

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: could not start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run());
    // Dropping the runtime would wait for stuck blocking tasks indefinitely.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    code
}

async fn run() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(args)) => args,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };

    if args.mcp && (args.update.is_some() || args.bind.is_some() || args.port.is_some()) {
        eprintln!("error: mcp only accepts --profile and --config");
        return ExitCode::from(2);
    }
    if args.check_config && args.mcp {
        eprintln!("error: --check-config cannot be combined with mcp");
        return ExitCode::from(2);
    }
    if args.check_engines && (args.mcp || args.check_config || args.update.is_some()) {
        eprintln!(
            "error: --check-engines only accepts --profile, --config, --query, --timeout and --json"
        );
        return ExitCode::from(2);
    }
    if args.check_engines && (args.bind.is_some() || args.port.is_some()) {
        eprintln!("error: --check-engines does not open a socket; drop --bind/--port");
        return ExitCode::from(2);
    }
    if args.check_config && args.update.is_some() {
        eprintln!("error: --check-config cannot be combined with an update action");
        return ExitCode::from(2);
    }
    if !args.check_engines && (args.query.is_some() || args.timeout.is_some() || args.json) {
        eprintln!("error: --query, --timeout and --json need --check-engines");
        return ExitCode::from(2);
    }
    let probe_timeout = match args.timeout {
        None => rustxng::probe::DEFAULT_TIMEOUT,
        Some(seconds) => match rustxng::settings::timeout_from_secs(seconds) {
            Some(timeout) if !timeout.is_zero() => timeout,
            _ => {
                eprintln!("error: --timeout needs a positive number of seconds, at most one year");
                return ExitCode::from(2);
            }
        },
    };
    if let Some(install) = args.update {
        init_tracing(false);
        return match rustxng::update::run(install).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let profile = match args
        .profile
        .map(Ok)
        .or_else(|| Profile::from_env().transpose())
    {
        Some(Ok(profile)) => profile,
        Some(Err(error)) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
        None => Profile::Standard,
    };
    let settings_path = args.config.or_else(Settings::path_from_env);
    let mut settings = match Settings::load_profile(settings_path.as_deref(), profile) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    init_tracing(settings.general.debug);
    // Probes and stdio MCP never listen, so an unusable address must not stop them.
    let address = if args.check_engines || args.mcp {
        None
    } else {
        match apply_listener(&mut settings, args.bind, args.port) {
            Ok(address) => Some(address),
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        }
    };

    let warnings = settings.warnings();
    let searcher = match Searcher::new(settings) {
        Ok(searcher) => searcher,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    for warning in &warnings {
        tracing::warn!("{}", warning);
    }
    if args.check_engines {
        print_profile_notice(profile);
        let options = rustxng::probe::ProbeOptions {
            query: args
                .query
                .unwrap_or_else(|| rustxng::probe::DEFAULT_QUERY.to_string()),
            timeout: probe_timeout,
            concurrency: rustxng::probe::DEFAULT_CONCURRENCY,
        };
        let summary = rustxng::probe::run(&searcher, &options).await;
        // A diagnostic must keep exit code 0 even when its reader goes away
        // (for example `--check-engines | head`), so write errors are ignored.
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        if args.json {
            let _ = writeln!(out, "{}", summary.to_json(profile.name()));
        } else {
            for report in &summary.engines {
                if writeln!(out, "{}", report.line()).is_err() {
                    break;
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    if args.check_config {
        let index_open = searcher.local_index.is_some() || searcher.wiki_index.is_some();
        let readiness = rustxng::diagnostics::Readiness::evaluate(
            &searcher.settings,
            searcher.registry.len(),
            Some(index_open),
        )
        .with_index_state(
            &searcher.settings,
            searcher.local_index.is_some(),
            searcher.wiki_index.is_some(),
        );
        // No search has run yet, so only the circuit policy can be reported
        // here. The live per-engine phases are on `/stats` and `/metrics`.
        let circuit = &searcher.settings.search.circuit;
        let report = serde_json::json!({
            "profile": profile.name(),
            "settings_schema_version": readiness.settings_schema_version,
            "ready": readiness.ready,
            "engines": readiness.engines,
            "local_index": readiness.local_index,
            "reasons": readiness.reasons,
            "degraded": readiness.degraded,
            "warnings": warnings,
            "circuit": {
                "enabled": circuit.enabled,
                "window": circuit.window,
                "failure_ratio": circuit.failure_ratio,
                "minimum_samples": circuit.minimum_samples,
                "open_seconds": circuit.open_seconds,
                "max_open_seconds": circuit.max_open_seconds,
            },
        });
        println!("{report}");
        return ExitCode::SUCCESS;
    }
    print_profile_notice(profile);
    if args.mcp {
        return match rustxng::mcp::serve_stdio(searcher).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }
    tracing::info!(
        profile = profile.name(),
        engines = searcher.registry.len(),
        "{}",
        version_string()
    );

    let shutdown_grace = searcher.settings.server.shutdown_grace();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut state = AppState::new(searcher).with_shutdown(stop_rx.clone());

    let address = address.expect("the listen address is resolved before serving");
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("error: could not listen on {address}: {error}");
            return ExitCode::FAILURE;
        }
    };
    // Scheduled CTI checks run only once the server is listening, and end
    // with it.
    #[cfg(feature = "cti")]
    if let Some(Ok(collector)) = &state.cti {
        rustxng::cti::scheduler::spawn(collector.clone(), stop_rx.clone());
    }
    #[cfg(not(feature = "cti"))]
    if state.settings().cti.enabled {
        tracing::warn!(
            "cti.enabled is set but this binary was built without the `cti` feature; /cti/extract and scheduled CTI checks are unavailable"
        );
    }
    let limiter = state.limiter.clone();
    // Behind a proxy every client shares the proxy's address.
    let peers = PeerSlots::new(MAX_CONNECTIONS_PER_PEER, move |ip| {
        ip.is_loopback() || limiter.is_trusted_proxy(ip)
    });
    let local = listener.local_addr().unwrap_or(address);
    // `--port 0` picks a port, which generated links have to name.
    if address.port() == 0 && state.settings().server.base_url.is_none() {
        let mut settings = state.settings().clone();
        settings.server.port = local.port();
        state.base_url = Some(settings.base_url());
    }

    // Track in-flight requests and last completion so an idle sidecar exits only when quiet.
    let idle_seconds = idle_timeout_seconds(&state);
    let tracker = Arc::new(IdleTracker::new());
    let request_tracker = tracker.clone();
    // Handlers are installed before the address is announced, so no signal is lost.
    let signals = StopSignals::install();
    reload_indexes_on_hangup(state.searcher.clone());
    let app = web::router(state)
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let guard = request_tracker.enter();
                async move { hold_until_sent(next.run(request).await, guard) }
            },
        ));
    tracing::info!("listening on http://{local}");

    tokio::spawn(async move {
        shutdown_reason(signals, tracker, idle_seconds).await;
        let _ = stop_tx.send(true);
        // A thread outlives a wedged runtime, so the process always ends.
        std::thread::spawn(move || {
            std::thread::sleep(shutdown_grace + HARD_EXIT_MARGIN);
            eprintln!("shutdown did not finish in time; exiting");
            std::process::exit(0);
        });
    });
    serve(
        listener,
        app,
        stop_rx,
        shutdown_grace,
        peers,
        WRITE_STALL_TIMEOUT,
    )
    .await;
    ExitCode::SUCCESS
}

/// The connections each client holds.
struct PeerSlots {
    limit: usize,
    exempt: Box<dyn Fn(IpAddr) -> bool + Send + Sync>,
    active: Mutex<HashMap<IpAddr, usize>>,
}

impl PeerSlots {
    fn new(limit: usize, exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            limit,
            exempt: Box::new(exempt),
            active: Mutex::default(),
        })
    }

    /// Reserves a connection for `ip`; `None` when it holds too many already.
    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PeerSlot> {
        let ip = ip.to_canonical();
        if (self.exempt)(ip) {
            return Some(PeerSlot(None));
        }
        let client = client_key(ip);
        let mut active = self.active();
        let held = active.entry(client).or_default();
        if *held >= self.limit {
            return None;
        }
        *held += 1;
        Some(PeerSlot(Some((self.clone(), client))))
    }

    fn active(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The address that stands for a client: one IPv6 host controls a whole /64.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
    }
}

/// Releases a client's connection when dropped; empty for exempt clients.
struct PeerSlot(Option<(Arc<PeerSlots>, IpAddr)>);

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let Some((slots, client)) = self.0.take() else {
            return;
        };
        let mut active = slots.active();
        if let Some(held) = active.get_mut(&client) {
            *held -= 1;
            if *held == 0 {
                active.remove(&client);
            }
        }
    }
}

/// A stream that fails once a write has been blocked for `limit`.
///
/// Only a pending write runs the clock, so a quiet event stream stays open.
struct WriteStallGuard<S> {
    inner: S,
    limit: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> WriteStallGuard<S> {
    fn new(inner: S, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            stalled: None,
        }
    }

    fn watch(
        &mut self,
        context: &mut Context<'_>,
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if written.is_ready() {
            self.stalled = None;
            return written;
        }
        let limit = self.limit;
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        ready!(stalled.as_mut().poll(context));
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the client stopped reading the response",
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteStallGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteStallGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(context, bytes);
        self.watch(context, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write_vectored(context, slices);
        self.watch(context, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// Serves HTTP/1 until stopped, then drains connections for at most `grace`.
async fn serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    stop: watch::Receiver<bool>,
    grace: Duration,
    peers: Arc<PeerSlots>,
    write_stall: Duration,
) {
    let mut builder = auto::Builder::new(TokioExecutor::new()).http1_only();
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    let builder = Arc::new(builder);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    let accept = async {
        loop {
            let Ok(slot) = slots.clone().acquire_owned().await else {
                return;
            };
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    accept_failed(error).await;
                    continue;
                }
            };
            let Some(peer_slot) = peers.acquire(peer.ip()) else {
                tracing::debug!(%peer, "too many connections from one client");
                continue;
            };
            let service =
                TowerToHyperService::new(app.clone().layer(axum::Extension(ConnectInfo(peer))));
            let builder = builder.clone();
            let mut stop = stop.clone();
            tokio::spawn(async move {
                let _slots = (slot, peer_slot);
                let stream = TokioIo::new(WriteStallGuard::new(stream, write_stall));
                let connection = builder.serve_connection(stream, service);
                tokio::pin!(connection);
                let result = tokio::select! {
                    result = connection.as_mut() => result,
                    () = stop_requested(&mut stop) => {
                        connection.as_mut().graceful_shutdown();
                        connection.await
                    }
                };
                if let Err(error) = result {
                    tracing::debug!(%error, "connection ended with an error");
                }
            });
        }
    };
    let mut stopped = stop.clone();
    tokio::select! {
        () = accept => {}
        () = stop_requested(&mut stopped) => {}
    }
    drop(listener);
    // Every slot free again means every connection has closed.
    if tokio::time::timeout(grace, slots.acquire_many(MAX_CONNECTIONS))
        .await
        .is_err()
    {
        tracing::warn!(
            ?grace,
            "shutdown grace elapsed; stopping with requests still running"
        );
    }
}

async fn stop_requested(stop: &mut watch::Receiver<bool>) {
    // A dropped sender means nothing can ask for a stop any more, so stop too.
    let _ = stop.wait_for(|stop| *stop).await;
}

async fn accept_failed(error: std::io::Error) {
    use std::io::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    ) {
        return;
    }
    // Typically descriptor exhaustion: retrying at once would spin.
    tracing::error!(%error, "could not accept a connection");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// Reopens the local indexes on every SIGHUP.
fn reload_indexes_on_hangup(searcher: Arc<Searcher>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(hangup) => hangup,
            Err(error) => {
                tracing::warn!(%error, "cannot watch SIGHUP, indexes reload only on restart");
                return;
            }
        };
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                let reloading = searcher.clone();
                match tokio::task::spawn_blocking(move || reloading.reload_local_indexes()).await {
                    Ok(()) => {
                        tracing::info!(open = searcher.has_open_index(), "local indexes reloaded")
                    }
                    Err(error) => tracing::warn!(%error, "local index reload failed"),
                }
            }
        });
    }
    #[cfg(not(unix))]
    drop(searcher);
}

/// Apply the `--bind`/`--port` overrides to `settings.server` and return the
/// listen address.
///
/// The overrides are written back so everything derived from the settings
/// (notably the generated `Settings::base_url` used for feeds, OpenSearch and
/// proxied links) points at the port actually listened on. An explicitly
/// configured `server.base_url` is left untouched: it names the public URL,
/// which may differ from the local listener (reverse proxy, container port
/// mapping).
fn apply_listener(
    settings: &mut Settings,
    bind: Option<String>,
    port: Option<u16>,
) -> Result<SocketAddr, String> {
    if let Some(bind) = bind {
        settings.server.bind_address = bind;
    }
    if let Some(port) = port {
        settings.server.port = port;
    }
    let (bind, port) = (&settings.server.bind_address, settings.server.port);
    format!("{bind}:{port}")
        .parse()
        .map_err(|error| format!("invalid listen address {bind}:{port}: {error}"))
}

/// Seconds since the epoch.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The idle timeout the settings or RUSTXNG_IDLE_TIMEOUT ask for.
fn idle_timeout_seconds(state: &AppState) -> u64 {
    if let Ok(value) = std::env::var("RUSTXNG_IDLE_TIMEOUT") {
        if let Ok(seconds) = value.trim().parse() {
            return seconds;
        }
    }
    state.searcher.settings.server.idle_timeout
}

/// Tracks active requests and last completion timestamp for idle shutdown.
struct IdleTracker {
    activity: AtomicU64,
    active: std::sync::atomic::AtomicUsize,
}

impl IdleTracker {
    fn new() -> Self {
        Self {
            activity: AtomicU64::new(unix_now()),
            active: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn enter(self: &Arc<Self>) -> ActiveRequestGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        self.activity.store(unix_now(), Ordering::Release);
        ActiveRequestGuard(Arc::clone(self))
    }

    fn is_idle(&self, now: u64, idle_seconds: u64) -> Option<u64> {
        if self.active.load(Ordering::Acquire) > 0 {
            return None;
        }
        let idle = now.saturating_sub(self.activity.load(Ordering::Acquire));
        (idle >= idle_seconds).then_some(idle)
    }
}

struct ActiveRequestGuard(Arc<IdleTracker>);

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        // Refresh the idle clock before releasing the active count so the timer
        // never observes zero active requests with a pre-request timestamp.
        self.0.activity.store(unix_now(), Ordering::Release);
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Keeps a request active until its response body is finished or dropped.
fn hold_until_sent(response: Response, guard: ActiveRequestGuard) -> Response {
    use axum::body::{Body, HttpBody as _};
    use axum::http::header::CONTENT_LENGTH;

    if response.body().is_end_stream() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    // The wrapping stream hides the size from the HTTP server.
    if let Some(length) = body.size_hint().exact() {
        parts
            .headers
            .entry(CONTENT_LENGTH)
            .or_insert_with(|| length.into());
    }
    let stream = body.into_data_stream().map(move |chunk| {
        let _held = &guard;
        chunk
    });
    Response::from_parts(parts, Body::from_stream(stream))
}

/// Resolve when the process should stop: a signal, or an idle timeout.
async fn shutdown_reason(signals: StopSignals, tracker: Arc<IdleTracker>, idle_seconds: u64) {
    if idle_seconds == 0 {
        signals.received().await;
        return;
    }
    tokio::select! {
        () = signals.received() => {}
        () = async {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if let Some(idle) = tracker.is_idle(unix_now(), idle_seconds) {
                    tracing::info!(idle, "idle timeout reached, shutting down");
                    return;
                }
            }
        } => {}
    }
}

/// SIGINT (Ctrl-C) and, on Unix, SIGTERM.
///
/// Containers and service managers send SIGTERM: without watching it, `docker
/// stop` or `systemctl stop` would kill the process after the grace period
/// instead of letting in-flight requests finish.
struct StopSignals {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
}

impl StopSignals {
    /// Registers the handlers now rather than at first poll.
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let watch = |kind| {
                signal(kind)
                    .inspect_err(|error| tracing::warn!(%error, "cannot watch a stop signal"))
                    .ok()
            };
            Self {
                terminate: watch(SignalKind::terminate()),
                interrupt: watch(SignalKind::interrupt()),
            }
        }
        #[cfg(not(unix))]
        Self {}
    }

    async fn received(self) {
        #[cfg(unix)]
        {
            async fn next(signal: Option<tokio::signal::unix::Signal>) {
                match signal {
                    Some(mut signal) => {
                        signal.recv().await;
                    }
                    // An unwatched signal keeps its default action.
                    None => std::future::pending().await,
                }
            }
            tokio::select! {
                () = next(self.terminate) => {}
                () = next(self.interrupt) => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        tracing::info!("shutting down");
    }
}

/// A one-time startup notice for the selected profile. `None` means no extra
/// notice: Standard ships only reviewed keyless entries and Clean makes no
/// external provider requests.
fn profile_notice(profile: Profile) -> Option<&'static str> {
    match profile {
        Profile::Full => Some(
            "NOTICE: the `full` profile enables HTML providers whose terms may forbid \
             automated access, in addition to the standard set. Review each provider's \
             conditions in docs/PROVIDERS.md before sending queries; personal use does \
             not override provider terms.",
        ),
        Profile::Standard | Profile::Clean => None,
    }
}

/// Print the profile notice once, to stderr so MCP stdio transport stays clean.
fn print_profile_notice(profile: Profile) {
    if let Some(notice) = profile_notice(profile) {
        eprintln!("{notice}");
        tracing::warn!("{}", notice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings_on(bind: &str, port: u16, base_url: Option<&str>) -> Settings {
        let mut settings = Settings::default();
        settings.server.bind_address = bind.into();
        settings.server.port = port;
        settings.server.base_url = base_url.map(str::to_string);
        settings
    }

    #[test]
    fn cli_port_reaches_the_generated_base_url() {
        let mut settings = settings_on("127.0.0.1", 29483, None);
        let address = apply_listener(&mut settings, None, Some(9000)).unwrap();
        assert_eq!(address, "127.0.0.1:9000".parse::<SocketAddr>().unwrap());
        assert_eq!(settings.base_url(), "http://127.0.0.1:9000");
    }

    #[test]
    fn cli_bind_and_port_reach_the_generated_base_url() {
        let mut settings = settings_on("127.0.0.1", 29483, None);
        let address = apply_listener(&mut settings, Some("0.0.0.0".into()), Some(8123)).unwrap();
        assert_eq!(address, "0.0.0.0:8123".parse::<SocketAddr>().unwrap());
        // A wildcard bind is not a reachable host; the generated URL uses localhost.
        assert_eq!(settings.base_url(), "http://localhost:8123");
    }

    #[test]
    fn explicit_public_base_url_survives_listener_overrides() {
        let public = "https://search.example.org/";
        let mut settings = settings_on("127.0.0.1", 29483, Some(public));
        let address = apply_listener(&mut settings, Some("0.0.0.0".into()), Some(9000)).unwrap();
        assert_eq!(address, "0.0.0.0:9000".parse::<SocketAddr>().unwrap());
        assert_eq!(settings.server.base_url.as_deref(), Some(public));
        // Links append their own slash.
        assert_eq!(settings.base_url(), public.trim_end_matches('/'));
    }

    #[test]
    fn without_overrides_the_configured_listener_is_used() {
        let mut settings = settings_on("127.0.0.1", 29483, None);
        let address = apply_listener(&mut settings, None, None).unwrap();
        assert_eq!(address, "127.0.0.1:29483".parse::<SocketAddr>().unwrap());
        assert_eq!(settings.base_url(), "http://127.0.0.1:29483");
    }

    #[test]
    fn invalid_bind_address_is_reported() {
        let mut settings = settings_on("127.0.0.1", 29483, None);
        let error = apply_listener(&mut settings, Some("not an ip".into()), None).unwrap_err();
        assert!(error.contains("not an ip:29483"), "{error}");
    }

    #[test]
    fn full_profile_notice_warns_about_provider_terms() {
        let notice = profile_notice(Profile::Full).expect("full prints a notice");
        assert!(notice.contains("HTML providers"), "{notice}");
        assert!(notice.contains("docs/PROVIDERS.md"), "{notice}");
        assert!(notice.contains("terms"), "{notice}");
        assert!(profile_notice(Profile::Standard).is_none());
        assert!(profile_notice(Profile::Clean).is_none());
    }

    #[test]
    fn idle_tracker_waits_for_active_requests_to_finish() {
        let tracker = Arc::new(IdleTracker::new());
        let guard = tracker.enter();
        tracker.activity.store(0, Ordering::Release);
        assert!(
            tracker.is_idle(10_000, 1).is_none(),
            "an in-flight request must block idle shutdown even past the idle window"
        );
        drop(guard);
        let after = tracker.activity.load(Ordering::Acquire);
        assert!(
            tracker.is_idle(after, 10).is_none(),
            "dropping the guard refreshes the idle timer"
        );
        assert_eq!(tracker.is_idle(after + 10, 10), Some(10));
    }

    #[tokio::test]
    async fn a_request_stays_active_until_its_body_ends_or_is_dropped() {
        use axum::body::{Body, to_bytes};
        use axum::response::IntoResponse as _;

        let tracker = Arc::new(IdleTracker::new());
        let active = || tracker.active.load(Ordering::Acquire);

        let endless = futures::stream::pending::<Result<Vec<u8>, io::Error>>();
        let response = Response::new(Body::from_stream(endless));
        let response = hold_until_sent(response, tracker.enter());
        assert_eq!(active(), 1, "an open stream is activity");
        drop(response);
        assert_eq!(active(), 0);

        let response = hold_until_sent("hello".into_response(), tracker.enter());
        assert_eq!(response.headers()["content-length"], "5");
        assert_eq!(active(), 1);
        let body = to_bytes(response.into_body(), 64).await.unwrap();
        assert_eq!((&body[..], active()), (&b"hello"[..], 0));

        let empty = hold_until_sent(().into_response(), tracker.enter());
        assert_eq!(active(), 0, "nothing is left to send");
        drop(empty);
    }

    #[test]
    fn connections_are_counted_per_client() {
        let ip = |value: &str| value.parse::<IpAddr>().unwrap();
        let peers = PeerSlots::new(2, |ip| ip.is_loopback());
        let first = peers.acquire(ip("203.0.113.7")).unwrap();
        // The mapped form is the same client.
        let _second = peers.acquire(ip("::ffff:203.0.113.7")).unwrap();
        assert!(peers.acquire(ip("203.0.113.7")).is_none());
        assert!(peers.acquire(ip("203.0.113.8")).is_some());
        drop(first);
        assert!(peers.acquire(ip("203.0.113.7")).is_some());

        let _sixes = ["2001:db8::1", "2001:db8::2"].map(|host| peers.acquire(ip(host)).unwrap());
        assert!(peers.acquire(ip("2001:db8::3")).is_none());
        assert!(peers.acquire(ip("2001:db8:0:1::3")).is_some());

        let local: Vec<_> = (0..10).map(|_| peers.acquire(ip("127.0.0.1"))).collect();
        assert!(local.iter().all(Option::is_some));
        drop((_second, _sixes));
        assert!(peers.active().is_empty(), "released clients are forgotten");
    }

    /// Serves `app` on loopback, which is not exempt from `peers` here.
    async fn start(app: axum::Router, peers: Arc<PeerSlots>, write_stall: Duration) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_running, stop) = watch::channel(false);
            serve(listener, app, stop, Duration::ZERO, peers, write_stall).await;
        });
        address
    }

    async fn request(address: SocketAddr) -> tokio::net::TcpStream {
        use tokio::io::AsyncWriteExt as _;
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream
    }

    async fn wait_until_released(peers: &PeerSlots) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !peers.active().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the connection must be released");
    }

    #[tokio::test]
    async fn excess_connections_are_closed_until_a_slot_frees_up() {
        use tokio::io::AsyncReadExt as _;
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "served" }));
        let peers = PeerSlots::new(1, |_| false);
        let address = start(app, peers.clone(), WRITE_STALL_TIMEOUT).await;

        let held = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut excess = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut buffer = [0; 16];
        let read = tokio::time::timeout(Duration::from_secs(5), excess.read(&mut buffer));
        assert_eq!(read.await.expect("closed at once").unwrap(), 0);

        drop(held);
        wait_until_released(&peers).await;
        let mut answer = String::new();
        let mut served = request(address).await;
        served.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("served"), "{answer}");
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_loses_its_connection() {
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                let chunks =
                    futures::stream::repeat_with(|| Ok::<_, io::Error>(vec![0; 64 * 1024]));
                axum::body::Body::from_stream(chunks)
            }),
        );
        let peers = PeerSlots::new(1, |_| false);
        let address = start(app, peers.clone(), Duration::from_millis(100)).await;
        let unread = request(address).await;
        tokio::time::timeout(Duration::from_secs(5), unread.readable())
            .await
            .expect("the response started")
            .unwrap();
        wait_until_released(&peers).await;
    }

    #[tokio::test]
    async fn a_quiet_response_stream_outlives_the_write_timeout() {
        use tokio::io::AsyncReadExt as _;
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                let events = futures::stream::iter(["first", "last"]).then(|event| async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok::<_, io::Error>(event)
                });
                axum::body::Body::from_stream(events)
            }),
        );
        let peers = PeerSlots::new(1, |_| false);
        let address = start(app, peers, Duration::from_millis(50)).await;
        let mut answer = String::new();
        let mut stream = request(address).await;
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(
            answer.contains("first") && answer.contains("last"),
            "{answer}"
        );
    }
}
