//! API server implementation

use crate::middleware;
use crate::routes::{self, prometheus::MetricsHandle, sessions::AppState};
use arc_swap::ArcSwap;
use axum::middleware as axum_middleware;
use axum::Router;
use axum_server::tls_rustls::{bind_rustls, RustlsConfig};
use forge_core::EventBus;
use forge_engine::{SessionManager, SessionManagerConfig};
use forge_mixer::MixerOptions;
use forge_rtp::PortPoolConfig;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::{error, info, warn};

/// API server configuration
#[derive(Debug, Clone)]
pub struct ApiServerConfig {
    pub bind_addr: SocketAddr,
    pub enable_cors: bool,
    pub port_range_min: u16,
    pub port_range_max: u16,
    pub allowed_origins: Vec<String>,
    pub disable_auth: bool,
    pub auth_tokens: Vec<String>,
    /// Admin-scoped bearer tokens. These grant `TokenScope::Admin` and are
    /// required for cluster-level operations (HA failover, drain). Keep
    /// this list separate from `auth_tokens` so that Operator-scoped tokens
    /// — which are held by call-control code on the hot path — cannot
    /// trigger cluster-disrupting operations (audit finding C6).
    pub admin_tokens: Vec<String>,
    /// Optional separate listener that only serves admin routes. When
    /// `Some`, the process additionally binds this address and exposes
    /// admin endpoints there so operators can firewall-restrict the admin
    /// surface to internal VIPs / management networks. When `None`, admin
    /// endpoints are served on `bind_addr` and protected purely by scope
    /// enforcement (still safe — admin scope is required).
    pub admin_bind: Option<SocketAddr>,
    pub rate_limit_requests_per_window: usize,
    pub rate_limit_window_secs: u64,
    pub trusted_proxies: Vec<IpAddr>, // IPs allowed to set X-Forwarded-For
    pub enable_https: bool,
    pub https_bind: Option<SocketAddr>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub recording_base_dir: PathBuf,
    pub recording_root_jail: PathBuf,
    pub prompts_base_dir: PathBuf,
    pub siprec_enabled: bool,
    pub siprec_output_dir: PathBuf,
    pub siprec_format: forge_core::AudioFormat,
    pub xdp_enabled: bool,
    pub xdp_interface: String,
    pub xdp_mode: String,
    pub ai_allowed_endpoints: Vec<String>,
    pub mixer_max_buffer_frames: usize,
    /// High availability configuration (optional, requires 'ha' feature)
    #[cfg(feature = "ha")]
    pub ha_config: Option<forge_core::config::HAConfig>,
}

impl Default for ApiServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".parse().unwrap(),
            enable_cors: false,
            port_range_min: 10000,
            port_range_max: 20000,
            allowed_origins: vec![],
            disable_auth: false,
            auth_tokens: vec![uuid::Uuid::new_v4().to_string()],
            admin_tokens: Vec::new(),
            admin_bind: None,
            rate_limit_requests_per_window: 120,
            rate_limit_window_secs: 60,
            trusted_proxies: Vec::new(), // No proxies trusted by default
            enable_https: false,
            https_bind: None,
            tls_cert: None,
            tls_key: None,
            recording_base_dir: PathBuf::from("/var/lib/forge/recordings"),
            recording_root_jail: PathBuf::from("/var/lib/forge"),
            prompts_base_dir: PathBuf::from("/var/lib/forge/prompts"),
            siprec_enabled: false,
            siprec_output_dir: PathBuf::from("/var/lib/forge/siprec"),
            siprec_format: forge_core::AudioFormat::pcm_mono(),
            xdp_enabled: false,
            xdp_interface: "lo".to_string(),
            xdp_mode: "generic".to_string(),
            ai_allowed_endpoints: forge_core::config::default_ai_allowed_endpoints(),
            mixer_max_buffer_frames: forge_core::config::default_mixer_max_buffer_frames(),
            #[cfg(feature = "ha")]
            ha_config: None, // HA disabled by default
        }
    }
}

/// API server
/// Serves the HTTP listener in place of the server's own serving
/// ([`ApiServer::with_http_serve`]): given the bound listener, the router,
/// and a future that resolves when the server shuts down.
pub type HttpServe = Box<
    dyn FnOnce(
            TcpListener,
            axum::Router,
            std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), std::io::Error>> + Send>,
        > + Send
        + Sync,
>;

pub struct ApiServer {
    config: ApiServerConfig,
    state: Arc<AppState>,
    controls: ApiControls,
    http_serve: Option<HttpServe>,
    #[allow(dead_code)]
    siprec_manager: Option<forge_siprec::SiprecManager>,
    #[cfg(feature = "ha")]
    ha_manager: Option<Arc<crate::ha::HAManager>>,
}

impl ApiServer {
    /// Create a new API server with the given configuration
    pub async fn new(config: ApiServerConfig) -> Self {
        // Initialize Prometheus metrics exporter
        let metrics_handle = Arc::new(MetricsHandle::init());
        info!("✓ Prometheus metrics initialized");

        // Enforce safer defaults: require auth when binding beyond loopback
        let bind_is_loopback = config.bind_addr.ip().is_loopback();
        if config.disable_auth {
            if !bind_is_loopback {
                warn!(
                    "API authentication explicitly disabled while binding to {}. \
                     This will expose control APIs without protection.",
                    config.bind_addr
                );
            }
        } else if config.auth_tokens.is_empty() {
            panic!(
                "API authentication enabled but no auth_tokens configured. \
                 Provide at least one token or set disable_auth=true to run without auth."
            );
        }

        // Create session manager with port pool
        let port_pool_config = PortPoolConfig::new(config.port_range_min, config.port_range_max)
            .expect("Invalid port range configuration");

        let session_manager_config = SessionManagerConfig {
            port_pool_config,
            ..Default::default()
        };

        // Event bus for inter-component notifications
        let event_bus = Arc::new(EventBus::new());

        // Create session manager with XDP if enabled
        let session_manager = {
            #[cfg(all(target_os = "linux", feature = "xdp"))]
            {
                if config.xdp_enabled {
                    use forge_core::config::{XdpConfig, XdpMode};

                    let xdp_mode = match config.xdp_mode.to_lowercase().as_str() {
                        "native" => XdpMode::Native,
                        _ => XdpMode::Generic,
                    };

                    let xdp_config = XdpConfig {
                        enabled: true,
                        interface: config.xdp_interface.clone(),
                        mode: xdp_mode,
                        fallback: true,
                    };

                    info!(
                        "Initializing XDP on interface {} with mode {:?}",
                        xdp_config.interface, xdp_config.mode
                    );

                    SessionManager::new_with_xdp(
                        session_manager_config,
                        xdp_config,
                        Some(event_bus.clone()),
                    )
                    .await
                } else {
                    SessionManager::new(session_manager_config, Some(event_bus.clone()))
                }
            }

            #[cfg(not(all(target_os = "linux", feature = "xdp")))]
            {
                if config.xdp_enabled {
                    info!("XDP requested but not available on this platform or not compiled with 'xdp' feature");
                }
                SessionManager::new(session_manager_config, Some(event_bus.clone()))
            }
        };

        // Create conference bridge for media processing
        let mixer_options = MixerOptions {
            max_buffer_frames: config.mixer_max_buffer_frames,
            recording_base_dir: Some(config.recording_base_dir.clone()),
            recording_root_jail: Some(config.recording_root_jail.clone()),
            frame_clock: false,
        };

        let conference_bridge = Arc::new(
            forge_conference::ConferenceBridge::new(
                forge_core::AudioFormat::pcm_mono(),
                480, // 10ms frame at 48kHz
                mixer_options.clone(),
            )
            .expect("Failed to create conference bridge"),
        );
        info!("✓ Conference bridge initialized");

        // Start SIPREC manager if enabled
        let siprec_manager = if config.siprec_enabled {
            info!(
                "✓ SIPREC enabled; writing captures to {:?}",
                config.siprec_output_dir
            );
            Some(forge_siprec::SiprecManager::start(
                forge_siprec::SiprecManagerConfig {
                    output_dir: config.siprec_output_dir.clone(),
                    format: config.siprec_format,
                    auth_token: None,
                },
                event_bus.clone(),
            ))
        } else {
            None
        };

        // Validate recording base directory
        let canonical_recording_dir =
            Self::validate_recording_dir(&config.recording_base_dir, &config.recording_root_jail)
                .expect("Invalid recording base directory");
        info!(
            "✓ Recording directory validated: {:?}",
            canonical_recording_dir
        );

        // Validate CORS origins if CORS is enabled
        if config.enable_cors && !config.allowed_origins.is_empty() {
            Self::validate_cors_origins(&config.allowed_origins)
                .expect("Invalid CORS origin configuration");
            info!(
                "✓ CORS origins validated: {} origins",
                config.allowed_origins.len()
            );
        } else if config.enable_cors {
            info!("CORS enabled with empty allowlist; no origins will be permitted");
        }

        // Initialize HA manager if enabled and compiled with 'ha' feature
        #[cfg(feature = "ha")]
        let ha_manager = if let Some(ref ha_cfg) = config.ha_config {
            if ha_cfg.enabled {
                info!("HA enabled, initializing HAManager...");
                match crate::ha::HAManager::new(ha_cfg.clone(), Some(session_manager.clone())).await
                {
                    Ok(mgr) => {
                        // Start HA background tasks
                        if let Err(e) = mgr.clone().start().await {
                            error!("Failed to start HA background tasks: {}", e);
                            None
                        } else {
                            info!("✓ HAManager initialized and started");
                            Some(mgr)
                        }
                    }
                    Err(e) => {
                        error!("Failed to initialize HAManager: {}", e);
                        error!("Server will continue without HA support");
                        None
                    }
                }
            } else {
                info!("HA configuration present but disabled");
                None
            }
        } else {
            None
        };

        let state = Arc::new(AppState::new(
            session_manager,
            metrics_handle,
            conference_bridge,
            config.recording_base_dir.clone(),
            config.prompts_base_dir.clone(),
            config.ai_allowed_endpoints.clone(),
            event_bus.clone(),
            #[cfg(feature = "ha")]
            ha_manager.clone(),
        ));
        let controls = ApiControls {
            auth: Arc::new(ArcSwap::from_pointee(auth_config(
                &config.auth_tokens,
                &config.admin_tokens,
            ))),
            rate_limiter: Arc::new(ArcSwap::from_pointee(middleware::RateLimiter::new(
                config.rate_limit_requests_per_window,
                Duration::from_secs(config.rate_limit_window_secs),
                config.trusted_proxies.clone(),
            ))),
            cors: Arc::new(ArcSwap::from_pointee(CorsPolicy {
                enabled: config.enable_cors,
                origins: config.allowed_origins.clone(),
            })),
            trusted_proxies: config.trusted_proxies.clone(),
            state: state.clone(),
            tls: Arc::new(parking_lot::Mutex::new(None)),
        };

        Self {
            config,
            state,
            controls,
            http_serve: None,
            siprec_manager,
            #[cfg(feature = "ha")]
            ha_manager,
        }
    }

    /// What may be changed while the server runs (`ApiControls`).
    pub fn controls(&self) -> ApiControls {
        self.controls.clone()
    }

    /// Serves the HTTP listener with `serve` rather than the server's own
    /// `axum::serve`: for a caller that moves the listener while running.
    /// It is given the listener bound on `bind_addr`, the router (to be
    /// served with `into_make_service_with_connect_info::<SocketAddr>`),
    /// and a future that resolves at shutdown. HTTPS and the admin listener
    /// are served as before.
    pub fn with_http_serve(mut self, serve: HttpServe) -> Self {
        self.http_serve = Some(serve);
        self
    }

    /// Validate CORS origins are well-formed
    fn validate_cors_origins(origins: &[String]) -> Result<(), std::io::Error> {
        use axum::http::HeaderValue;

        // Wildcard is allowed (though not recommended)
        if origins.iter().any(|o| o == "*") {
            return Ok(());
        }

        // Check each origin is a valid HTTP header value
        let mut invalid_origins = Vec::new();
        for origin in origins {
            if let Err(_) = HeaderValue::from_str(origin) {
                invalid_origins.push(origin.clone());
            }
        }

        if !invalid_origins.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Invalid CORS origins (must be valid HTTP header values): {:?}",
                    invalid_origins
                ),
            ));
        }

        Ok(())
    }

    /// Validate that the recording directory exists, is within the jail root, and is writable
    fn validate_recording_dir(
        path: &PathBuf,
        jail_root: &PathBuf,
    ) -> Result<PathBuf, std::io::Error> {
        use std::fs;

        // Ensure jail root exists and is not a symlink
        if !jail_root.exists() {
            fs::create_dir_all(jail_root)?;
        }
        if fs::symlink_metadata(jail_root)?.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Recording root {:?} must not be a symlink", jail_root),
            ));
        }

        let jail_canonical = jail_root.canonicalize()?;

        // If target exists and is a symlink, reject
        if path.exists() && fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Recording directory {:?} must not be a symlink", path),
            ));
        }

        // Create directory if needed, then canonicalize
        if !path.exists() {
            fs::create_dir_all(path)?;
            info!("Created recording directory: {:?}", path);
        }
        let canonical = path.canonicalize()?;

        // Ensure path is under jail root
        if !canonical.starts_with(&jail_canonical) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Recording directory {:?} must be inside {:?}",
                    canonical, jail_canonical
                ),
            ));
        }

        // Check writeability with temp file inside the canonical path
        let test_file = canonical.join(format!(".forge_write_test-{}", std::process::id()));
        match fs::File::create(&test_file) {
            Ok(_) => {
                let _ = fs::remove_file(&test_file);
                Ok(canonical)
            }
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Recording directory {:?} is not writable: {}", canonical, e),
            )),
        }
    }

    async fn tls_config(&self) -> Result<Option<RustlsConfig>, std::io::Error> {
        if !self.config.enable_https {
            return Ok(None);
        }

        let cert = self.config.tls_cert.clone().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "TLS cert path not configured")
        })?;
        let key = self.config.tls_key.clone().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "TLS key path not configured")
        })?;

        let config = RustlsConfig::from_pem_file(cert, key).await.map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("Failed to load TLS config: {}", e),
            )
        })?;

        Ok(Some(config))
    }

    /// Build a Router from a state-coupled base, layering middleware and CORS.
    fn layer_middleware(&self, base: Router<Arc<AppState>>) -> Router {
        let mut router = base
            .with_state(self.state.clone())
            .layer(axum::extract::DefaultBodyLimit::max(10 * 1024 * 1024)); // 10 MB limit

        // The auth tokens and the rate limiter as they are now, for each
        // request: set again through [`ApiControls`].
        let (auth, rate_limiter) = (
            self.controls.auth.clone(),
            self.controls.rate_limiter.clone(),
        );
        let middleware_stack = ServiceBuilder::new()
            .layer(axum_middleware::from_fn(
                move |mut request: axum::extract::Request, next: axum_middleware::Next| {
                    let extensions = request.extensions_mut();
                    extensions.insert(auth.load_full().as_ref().clone());
                    extensions.insert(rate_limiter.load_full().as_ref().clone());
                    next.run(request)
                },
            ))
            .layer(axum_middleware::from_fn(middleware::auth::auth_middleware))
            .layer(axum_middleware::from_fn(
                middleware::rate_limit::rate_limit_middleware,
            ))
            .layer(middleware::tracing_layer());

        router = router.layer(middleware_stack);

        // CORS judged per request by the policy as it is now: off, or an
        // origin not listed, gets no `Access-Control-Allow-Origin`.
        let cors = self.controls.cors.clone();
        router = router.layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::predicate(
                    move |origin: &axum::http::HeaderValue, _| cors.load().allows(origin),
                ))
                .allow_methods(Any)
                .allow_headers(Any),
        );

        router
    }

    /// Build the main router (with all routes) or the public-only router
    /// (when a separate admin listener is configured).
    fn build_router(&self) -> Router {
        let base = if self.config.admin_bind.is_some() {
            routes::create_public_router()
        } else {
            routes::create_router()
        };
        self.layer_middleware(base)
    }

    /// Build the admin-only router. Only used when `admin_bind` is set.
    fn build_admin_router(&self) -> Router {
        self.layer_middleware(routes::create_admin_router())
    }

    /// Start the API server
    ///
    /// This will bind to the configured address and start serving requests.
    /// The server will run until the process is terminated.
    pub async fn serve(mut self) -> Result<(), std::io::Error> {
        let router = self.build_router();
        let tls_config = self.tls_config().await?;
        *self.controls.tls.lock() = tls_config.clone();

        info!("Starting Forge API server on {}", self.config.bind_addr);

        // Start session timeout monitoring (ensure idle sessions are cleaned up)
        self.state.session_manager.start_monitoring().await;

        let listener = TcpListener::bind(&self.config.bind_addr).await?;

        // Log available endpoints for HTTP
        info!("✓ HTTP server listening on {}", self.config.bind_addr);
        info!("  Health check: http://{}/health", self.config.bind_addr);
        info!(
            "  Sessions API: http://{}/v1/sessions",
            self.config.bind_addr
        );
        info!(
            "  Metrics (JSON): http://{}/v1/metrics",
            self.config.bind_addr
        );
        info!(
            "  Metrics (Prometheus): http://{}/metrics/prometheus",
            self.config.bind_addr
        );

        let http_server: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), std::io::Error>> + Send>,
        > = match self.http_serve.take() {
            Some(serve) => serve(listener, router.clone(), Box::pin(std::future::pending())),
            None => {
                let router = router.clone();
                Box::pin(async move {
                    axum::serve(
                        listener,
                        router.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .await
                    .map_err(|e| {
                        error!("HTTP server error: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
                })
            }
        };

        // Optionally start an admin-only listener (audit finding C6).
        // When `admin_bind` is set the main listener does not serve admin
        // routes; they are only reachable here.
        let admin_server: Option<
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), std::io::Error>> + Send>>,
        > = if let Some(admin_addr) = self.config.admin_bind {
            let admin_router = self.build_admin_router();
            info!("✓ Admin listener bound on {}", admin_addr);
            let admin_listener = TcpListener::bind(admin_addr).await?;
            Some(Box::pin(async move {
                axum::serve(
                    admin_listener,
                    admin_router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .map_err(|e| {
                    error!("Admin server error: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
            }))
        } else {
            None
        };

        // Optionally start HTTPS
        if let Some(tls) = tls_config {
            let https_addr = self.config.https_bind.unwrap_or(self.config.bind_addr);

            info!("✓ HTTPS server listening on {}", https_addr);
            info!("  Health check: https://{}/health", https_addr);
            info!("  Sessions API: https://{}/v1/sessions", https_addr);
            info!("  Metrics (JSON): https://{}/v1/metrics", https_addr);
            info!(
                "  Metrics (Prometheus): https://{}/metrics/prometheus",
                https_addr
            );

            let https = async move {
                bind_rustls(https_addr, tls)
                    .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .map_err(|e| {
                        error!("HTTPS server error: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
            };

            info!("Running both HTTP and HTTPS servers");
            if let Some(admin) = admin_server {
                tokio::try_join!(http_server, https, admin).map(|_| ())
            } else {
                tokio::try_join!(http_server, https).map(|_| ())
            }
        } else {
            info!("TLS disabled; HTTPS listener not started");
            if let Some(admin) = admin_server {
                tokio::try_join!(http_server, admin).map(|_| ())
            } else {
                http_server.await
            }
        }
    }

    /// Start the API server with graceful shutdown
    ///
    /// The server will shut down gracefully when the shutdown signal is received.
    pub async fn serve_with_shutdown(
        mut self,
        shutdown_signal: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), std::io::Error> {
        let router = self.build_router();
        let tls_config = self.tls_config().await?;
        *self.controls.tls.lock() = tls_config.clone();

        info!("Starting Forge API server on {}", self.config.bind_addr);

        // Start session timeout monitoring
        self.state.session_manager.start_monitoring().await;

        let listener = TcpListener::bind(&self.config.bind_addr).await?;

        info!("✓ API server listening on {}", self.config.bind_addr);
        info!("  Health check: http://{}/health", self.config.bind_addr);
        info!(
            "  Sessions API: http://{}/v1/sessions",
            self.config.bind_addr
        );
        info!(
            "  Metrics (JSON): http://{}/v1/metrics",
            self.config.bind_addr
        );
        info!(
            "  Metrics (Prometheus): http://{}/metrics",
            self.config.bind_addr
        );

        let shutdown_notify = Arc::new(Notify::new());
        let shutdown_task = shutdown_notify.clone();
        tokio::spawn(async move {
            shutdown_signal.await;
            shutdown_task.notify_waiters();
        });

        let http_server: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), std::io::Error>> + Send>,
        > = match self.http_serve.take() {
            Some(serve) => {
                let shutdown = shutdown_notify.clone().notified_owned();
                serve(listener, router.clone(), Box::pin(shutdown))
            }
            None => {
                let router = router.clone();
                let shutdown = shutdown_notify.clone();
                Box::pin(async move {
                    axum::serve(
                        listener,
                        router.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .with_graceful_shutdown(async move {
                        shutdown.notified().await;
                    })
                    .await
                    .map_err(|e| {
                        error!("HTTP server error: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
                })
            }
        };

        // Optional admin listener (audit finding C6)
        let admin_server: Option<
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), std::io::Error>> + Send>>,
        > = if let Some(admin_addr) = self.config.admin_bind {
            let admin_router = self.build_admin_router();
            info!("✓ Admin listener bound on {}", admin_addr);
            let admin_listener = TcpListener::bind(admin_addr).await?;
            let shutdown = shutdown_notify.clone();
            Some(Box::pin(async move {
                axum::serve(
                    admin_listener,
                    admin_router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move { shutdown.notified().await })
                .await
                .map_err(|e| {
                    error!("Admin server error: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
            }))
        } else {
            None
        };

        let result = if let Some(tls) = tls_config {
            let https_addr = self.config.https_bind.unwrap_or(self.config.bind_addr);

            info!("✓ HTTPS server listening on {}", https_addr);
            let https_router = router
                .clone()
                .into_make_service_with_connect_info::<SocketAddr>();
            let shutdown = shutdown_notify.clone();
            let https_server = async move {
                tokio::select! {
                    res = bind_rustls(https_addr, tls).serve(https_router) => {
                        res.map_err(|e| {
                            error!("HTTPS server error: {}", e);
                            std::io::Error::new(std::io::ErrorKind::Other, e)
                        })
                    }
                    _ = shutdown.notified() => Ok(())
                }
            };

            if let Some(admin) = admin_server {
                tokio::try_join!(http_server, https_server, admin).map(|_| ())
            } else {
                tokio::try_join!(http_server, https_server).map(|_| ())
            }
        } else {
            info!("TLS disabled; HTTPS listener not started");
            if let Some(admin) = admin_server {
                tokio::try_join!(http_server, admin).map(|_| ())
            } else {
                http_server.await
            }
        };

        // Stop session timeout monitoring on shutdown
        self.state.session_manager.stop_monitoring().await;

        // Stop HA manager if running
        #[cfg(feature = "ha")]
        if let Some(ref ha) = self.ha_manager {
            info!("Stopping HA manager...");
            if let Err(e) = ha.stop().await {
                error!("Error stopping HA manager: {}", e);
            } else {
                info!("✓ HA manager stopped");
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_creation() {
        let mut config = ApiServerConfig::default();
        let temp_root = std::env::temp_dir().join("forge-test-root");
        config.recording_root_jail = temp_root.clone();
        config.recording_base_dir = temp_root.join("recordings");
        let _server = ApiServer::new(config);
    }

    #[tokio::test]
    async fn test_router_building() {
        let mut config = ApiServerConfig::default();
        let temp_root = std::env::temp_dir().join("forge-test-root-router");
        config.recording_root_jail = temp_root.clone();
        config.recording_base_dir = temp_root.join("recordings");
        config.prompts_base_dir = std::env::temp_dir().join("forge-test-prompts");
        let server = ApiServer::new(config).await;
        let _router = server.build_router();
    }

    fn test_config(name: &str) -> ApiServerConfig {
        let mut config = ApiServerConfig::default();
        let temp_root = std::env::temp_dir().join(format!("forge-test-root-{name}"));
        config.recording_root_jail = temp_root.clone();
        config.recording_base_dir = temp_root.join("recordings");
        config.prompts_base_dir = std::env::temp_dir().join(format!("forge-test-prompts-{name}"));
        config.disable_auth = true;
        config
    }

    #[tokio::test]
    async fn the_port_range_is_set_while_running() {
        let server = ApiServer::new(test_config("ports")).await;
        let controls = server.controls();
        let pool = server.state.session_manager.port_pool();
        controls.set_port_range(42000, 42100).await.unwrap();
        assert_eq!(pool.config().min_port, 42000);
        assert_eq!(pool.available_count().await, 50);
        assert!(
            controls.set_port_range(42000, 42010).await.is_err(),
            "too small: refused"
        );
        assert_eq!(pool.config().min_port, 42000, "the range in use is kept");
    }

    #[tokio::test]
    async fn the_http_listener_is_served_by_the_callers_serve() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut config = test_config("http-serve");
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        config.bind_addr = probe.local_addr().unwrap();
        drop(probe);
        let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = ApiServer::new(config.clone())
            .await
            .with_http_serve(Box::new({
                let served = Arc::clone(&served);
                move |listener, router, shutdown| {
                    served.store(true, std::sync::atomic::Ordering::SeqCst);
                    Box::pin(async move {
                        axum::serve(
                            listener,
                            router.into_make_service_with_connect_info::<SocketAddr>(),
                        )
                        .with_graceful_shutdown(shutdown)
                        .await
                    })
                }
            }));
        let task = tokio::spawn(server.serve_with_shutdown(async move {
            let _ = stop_rx.await;
        }));
        let mut answer = String::new();
        for _ in 0..50 {
            if let Ok(mut s) = tokio::net::TcpStream::connect(config.bind_addr).await {
                s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                s.read_to_string(&mut answer).await.unwrap();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(served.load(std::sync::atomic::Ordering::SeqCst));
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let _ = stop_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .expect("the caller's serve ends at shutdown")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn controls_change_a_built_router() {
        use axum::body::Body;
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt;

        let mut config = ApiServerConfig::default();
        let temp_root = std::env::temp_dir().join("forge-test-root-controls");
        config.recording_root_jail = temp_root.clone();
        config.recording_base_dir = temp_root.join("recordings");
        config.prompts_base_dir = std::env::temp_dir().join("forge-test-prompts-controls");
        config.auth_tokens = vec!["first".to_string()];
        config.enable_cors = false;
        let server = ApiServer::new(config).await;
        let controls = server.controls();
        let router = server.build_router();

        let get = |token: &str, origin: &str| {
            let router = router.clone();
            let request = Request::builder()
                .uri("/no-such-route")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::ORIGIN, origin)
                .extension(axum::extract::ConnectInfo(SocketAddr::from((
                    [127, 0, 0, 1],
                    4000,
                ))))
                .body(Body::empty())
                .unwrap();
            async move { router.oneshot(request).await.unwrap() }
        };
        let allowed_origin = |response: &axum::response::Response| {
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .map(|v| v.to_str().unwrap().to_string())
        };

        // As built: the first token is taken, CORS is off.
        let response = get("first", "https://a.example").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(allowed_origin(&response), None);
        assert_eq!(
            get("second", "https://a.example").await.status(),
            StatusCode::UNAUTHORIZED
        );

        // New tokens are taken by the next request; the old one is refused.
        controls
            .set_auth(false, &["second".to_string()], &[])
            .unwrap();
        assert_eq!(
            get("second", "https://a.example").await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get("first", "https://a.example").await.status(),
            StatusCode::UNAUTHORIZED
        );

        // Authentication on with no token is refused, keeping what is in use.
        assert!(controls.set_auth(false, &[], &[]).is_err());
        assert_eq!(
            get("first", "https://a.example").await.status(),
            StatusCode::UNAUTHORIZED
        );

        // CORS for a listed origin only.
        controls
            .set_cors(true, &["https://a.example".to_string()])
            .unwrap();
        assert_eq!(
            allowed_origin(&get("second", "https://a.example").await).as_deref(),
            Some("https://a.example")
        );
        assert_eq!(
            allowed_origin(&get("second", "https://b.example").await),
            None
        );

        // An origin that is no header value is refused, keeping the policy.
        assert!(controls
            .set_cors(true, &["bad\norigin".to_string()])
            .is_err());
        assert_eq!(
            allowed_origin(&get("second", "https://a.example").await).as_deref(),
            Some("https://a.example")
        );

        // The rate limit, counting afresh.
        controls.set_rate_limit(1, Duration::from_secs(60));
        assert_eq!(
            get("second", "https://a.example").await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get("second", "https://a.example").await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // The AI endpoints and the mixer buffer for rooms made from now on.
        controls.set_ai_allowed_endpoints(vec!["wss://ai.example".to_string()]);
        assert_eq!(
            *server.state.ai_allowed_endpoints.read(),
            vec!["wss://ai.example".to_string()]
        );
        controls.set_mixer_max_buffer_frames(7);
        assert_eq!(
            server
                .state
                .conference_bridge
                .mixer_options()
                .max_buffer_frames,
            7
        );

        // No HTTPS listener: nothing to set an identity on.
        assert!(controls.reload_tls("cert.pem", "key.pem").await.is_err());
    }
}

/// The auth config for `auth_tokens` (Operator scope) and `admin_tokens`
/// (Admin scope). Separating the two ensures the call-control path (which
/// uses operator tokens) cannot trigger cluster-disrupting admin operations
/// (audit finding C6). With no admin tokens, the operator tokens are also
/// admin-capable for backwards compatibility, with a warning so operators
/// notice. No tokens at all is no authentication.
fn auth_config(auth_tokens: &[String], admin_tokens: &[String]) -> middleware::auth::AuthConfig {
    let mut scoped_tokens: Vec<middleware::auth::Token> = auth_tokens
        .iter()
        .cloned()
        .map(middleware::auth::Token::operator)
        .collect();
    for admin in admin_tokens {
        scoped_tokens.push(middleware::auth::Token::admin(admin.clone()));
    }
    if admin_tokens.is_empty() && !auth_tokens.is_empty() {
        warn!(
            "No admin_tokens configured; operator tokens will also satisfy \
             Admin-scope endpoints. Configure a separate `admin_tokens` \
             list to harden (audit finding C6)."
        );
        for op in auth_tokens {
            scoped_tokens.push(middleware::auth::Token::admin(op.clone()));
        }
    }
    middleware::auth::AuthConfig::from_tokens(scoped_tokens)
}

/// Which origins a browser may call the API from.
struct CorsPolicy {
    enabled: bool,
    origins: Vec<String>,
}

impl CorsPolicy {
    fn allows(&self, origin: &axum::http::HeaderValue) -> bool {
        self.enabled
            && self
                .origins
                .iter()
                .any(|o| o == "*" || o.as_bytes() == origin.as_bytes())
    }
}

/// What may be changed on a running [`ApiServer`], each taken from the next
/// request, room or TLS handshake on; what is in flight keeps what it
/// started with. Cheap to clone.
#[derive(Clone)]
pub struct ApiControls {
    auth: Arc<ArcSwap<middleware::auth::AuthConfig>>,
    rate_limiter: Arc<ArcSwap<middleware::RateLimiter>>,
    cors: Arc<ArcSwap<CorsPolicy>>,
    trusted_proxies: Vec<IpAddr>,
    state: Arc<AppState>,
    tls: Arc<parking_lot::Mutex<Option<RustlsConfig>>>,
}

impl ApiControls {
    /// The RTP port range sessions are given ports from, as
    /// [`ApiServerConfig`]'s `port_range_min` and `port_range_max`: taken
    /// by the next session. Ports held by sessions stay theirs. Refused,
    /// keeping the range in use, when it is not a valid range.
    pub async fn set_port_range(&self, min: u16, max: u16) -> Result<(), String> {
        let config = PortPoolConfig::new(min, max).map_err(|e| e.to_string())?;
        self.state
            .session_manager
            .port_pool()
            .set_range(config)
            .await;
        Ok(())
    }

    /// The bearer tokens, as [`ApiServerConfig`]'s `auth_tokens` and
    /// `admin_tokens`. Refused, keeping the tokens in use, when
    /// authentication is on and no token is given.
    pub fn set_auth(
        &self,
        disable_auth: bool,
        auth_tokens: &[String],
        admin_tokens: &[String],
    ) -> Result<(), String> {
        if !disable_auth && auth_tokens.is_empty() {
            return Err("API authentication enabled but no auth_tokens configured".to_string());
        }
        self.auth
            .store(Arc::new(auth_config(auth_tokens, admin_tokens)));
        Ok(())
    }

    /// Requests allowed per window and client. A new limiter: counts start
    /// afresh.
    pub fn set_rate_limit(&self, requests_per_window: usize, window: Duration) {
        self.rate_limiter
            .store(Arc::new(middleware::RateLimiter::new(
                requests_per_window,
                window,
                self.trusted_proxies.clone(),
            )));
    }

    /// Answer cross-origin requests from `origins` (`*` for any), or none.
    /// Refused, keeping the policy in use, for an origin that is not a
    /// header value.
    pub fn set_cors(&self, enabled: bool, origins: &[String]) -> Result<(), String> {
        if enabled {
            ApiServer::validate_cors_origins(origins).map_err(|e| e.to_string())?;
        }
        self.cors.store(Arc::new(CorsPolicy {
            enabled,
            origins: origins.to_vec(),
        }));
        Ok(())
    }

    /// The AI endpoints a session may stream to.
    pub fn set_ai_allowed_endpoints(&self, endpoints: Vec<String>) {
        *self.state.ai_allowed_endpoints.write() = endpoints;
    }

    /// How many frames a room's mixer buffers per participant, for the
    /// rooms made from now on.
    pub fn set_mixer_max_buffer_frames(&self, frames: usize) {
        let bridge = &self.state.conference_bridge;
        bridge.set_mixer_options(MixerOptions {
            max_buffer_frames: frames,
            ..bridge.mixer_options()
        });
    }

    /// Take `config` for the HTTPS listener's next handshakes: for a caller
    /// that builds and watches its own identity. Refused when the server
    /// serves no HTTPS.
    pub fn set_tls_config(&self, config: Arc<rustls::ServerConfig>) -> Result<(), std::io::Error> {
        match self.tls.lock().as_ref() {
            Some(tls) => {
                tls.reload_from_config(config);
                Ok(())
            }
            None => Err(std::io::Error::other("the server serves no HTTPS")),
        }
    }

    /// Load the HTTPS listener's certificate and key again, for the next
    /// handshake (a renewed certificate). Refused when the server serves no
    /// HTTPS, or the files do not load; the identity in use stays.
    pub async fn reload_tls(
        &self,
        cert: impl AsRef<std::path::Path>,
        key: impl AsRef<std::path::Path>,
    ) -> Result<(), std::io::Error> {
        let tls = self.tls.lock().clone();
        match tls {
            Some(tls) => tls.reload_from_pem_file(cert, key).await,
            None => Err(std::io::Error::other("the server serves no HTTPS")),
        }
    }
}
