use super::interface::{Interface, InterfaceMode};
use crate::transport::Transport;
use std::net::{TcpListener, TcpStream};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

// ── Global reconnect nudge ──────────────────────────────────────────────
// Shared by all TCP client reconnect loops. When the platform layer sees
// the network come back (a new network, or its own network access restored)
// it calls `nudge_reconnect()`, and every reconnect loop attempts at once
// instead of waiting out its backoff, which begins again at 5 s: right after
// Wi-Fi is back that attempt can still fail (No route to host, 4 of 23 times
// on a Pixel 5 with its server on the same Wi-Fi).
//
// A generation count, not a bare notify: a nudge that lands while a loop
// is mid-attempt (connecting, not waiting) must still cut the next wait
// short. Until 2026-09-25 such a nudge was lost and the loop slept its full
// backoff — up to RECONNECT_WAIT_MAX — with the network already back.
static RECONNECT_NUDGE: once_cell::sync::Lazy<(Mutex<u64>, Condvar)> =
    once_cell::sync::Lazy::new(|| (Mutex::new(0), Condvar::new()));

/// The clients that wait before their next attempt.
static WAITING_TO_RECONNECT: once_cell::sync::Lazy<Mutex<std::collections::HashSet<String>>> =
    once_cell::sync::Lazy::new(Default::default);

/// Wake all TCP client reconnect loops immediately, or cut their next wait
/// short if they are mid-attempt. Safe to call from any thread, including C FFI.
pub fn nudge_reconnect() {
    for name in WAITING_TO_RECONNECT.lock().unwrap().iter() {
        Transport::connection_begins(name);
    }
    let (lock, cvar) = &*RECONNECT_NUDGE;
    let mut generation = lock.lock().unwrap();
    *generation = generation.wrapping_add(1);
    cvar.notify_all();
}

/// The nudge count now. A reconnect loop takes it right before an attempt:
/// the attempt answers every nudge up to then.
fn nudge_generation() -> u64 {
    *RECONNECT_NUDGE.0.lock().unwrap()
}

/// Sleep for up to `secs`, or not at all once there has been a nudge since
/// `seen` (taken with `nudge_generation`).
fn wait_or_nudge(secs: u64, seen: u64) {
    let (lock, cvar) = &*RECONNECT_NUDGE;
    let generation = lock.lock().unwrap();
    let _ = cvar.wait_timeout_while(generation, Duration::from_secs(secs), |g| *g == seen);
}

/// HDLC framing for TCP Interface
pub struct Hdlc;

impl Hdlc {
    pub const FLAG: u8 = 0x7E;
    pub const ESC: u8 = 0x7D;
    pub const ESC_MASK: u8 = 0x20;

    pub fn escape(data: &[u8]) -> Vec<u8> {
        let mut escaped = Vec::with_capacity(data.len() + 10);
        for &byte in data {
            if byte == Self::ESC {
                escaped.push(Self::ESC);
                escaped.push(Self::ESC ^ Self::ESC_MASK);
            } else if byte == Self::FLAG {
                escaped.push(Self::ESC);
                escaped.push(Self::FLAG ^ Self::ESC_MASK);
            } else {
                escaped.push(byte);
            }
        }
        escaped
    }
}

/// KISS framing for TCP Interface
pub struct Kiss;

impl Kiss {
    pub const FEND: u8 = 0xC0;
    pub const FESC: u8 = 0xDB;
    pub const TFEND: u8 = 0xDC;
    pub const TFESC: u8 = 0xDD;
    pub const CMD_DATA: u8 = 0x00;
    pub const CMD_UNKNOWN: u8 = 0xFE;

    pub fn escape(data: &[u8]) -> Vec<u8> {
        let mut escaped = Vec::with_capacity(data.len() + 10);
        for &byte in data {
            if byte == Self::FESC {
                escaped.push(Self::FESC);
                escaped.push(Self::TFESC);
            } else if byte == Self::FEND {
                escaped.push(Self::FESC);
                escaped.push(Self::TFEND);
            } else {
                escaped.push(byte);
            }
        }
        escaped
    }
}

/// How `TcpClientInterface::verify_keepalive` judges the value getsockopt
/// reads back for an option it set.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[derive(Clone, Copy)]
enum Readback {
    /// An on/off option: only zero against nonzero means anything. Linux
    /// reads an enabled SO_KEEPALIVE back as 1, but macOS, like the BSDs,
    /// reads back the option's own bit (SO_KEEPALIVE = 0x8).
    Flag,
    /// A number (seconds, milliseconds, a probe count): must read back
    /// exactly as set, so a kernel that clamps it is caught.
    Exact,
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
impl Readback {
    /// Whether `got`, as getsockopt read it back, honours setting `want`.
    fn honoured(self, want: i32, got: i32) -> bool {
        match self {
            Readback::Flag => (want != 0) == (got != 0),
            Readback::Exact => got == want,
        }
    }
}

/// TCP Client Interface
/// 
/// Connects to a remote TCP server for Reticulum communication.
/// Supports both HDLC and KISS framing, automatic reconnection,
/// and I2P tunneling configuration.
pub struct TcpClientInterface {
    pub base: Interface,
    pub target_ip: String,
    pub target_port: u16,
    pub initiator: bool,
    pub reconnecting: bool,
    pub never_connected: bool,
    pub detached: bool,
    pub kiss_framing: bool,
    pub i2p_tunneled: bool,
    pub mode: u8,
    pub max_reconnect_tries: Option<usize>,
    pub connect_timeout: u64,
    socket: Option<TcpStream>,
    writing: bool,
    /// Shared kill-switch read by the read loop in its WouldBlock branch.
    /// `process_outgoing` sets this to `true` when a write fails so the
    /// read loop wakes within one read-timeout interval and proceeds to
    /// reconnect, instead of relying on `shutdown(Both)` propagating
    /// to the cloned read fd (which is observed to NOT happen reliably
    /// on long-running half-open connections — see
    /// /memories/repo/rfed-tcp-watchdog-failure.md).
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
    force_read_exit: Arc<AtomicBool>,
    /// Sentinel set when `start_heartbeat_loop` has spawned the
    /// per-interface heartbeat thread. Prevents double-spawn when
    /// `start_read_loop` is restarted (e.g. after detach/reattach).
    /// Cleared when the heartbeat thread exits.
    pub heartbeat_running: bool,
    /// For a connection a TCPServerInterface accepted: that server's list
    /// of connected clients, which this connection leaves when it closes,
    /// as RNS's TCPClientInterface.teardown removes itself from
    /// parent_interface.spawned_interfaces. None for an initiator.
    pub parent_spawned: Option<Weak<Mutex<Vec<Arc<Mutex<TcpClientInterface>>>>>>,
}

impl TcpClientInterface {
    pub const HW_MTU: usize = 262144;
    pub const BITRATE_GUESS: u64 = 10_000_000; // 10 Mbps
    pub const DEFAULT_IFAC_SIZE: usize = 16;
    pub const RECONNECT_WAIT_BASE: u64 = 5;  // seconds — first retry delay
    pub const RECONNECT_WAIT_MAX: u64  = 300; // seconds — cap (5 min)
    /// A connection the peer closes sooner than this is a reject, not a
    /// working link: it counts as a failed attempt so the backoff keeps
    /// climbing instead of restarting at 5 s. On 2026-09-23 rns.michmesh.net
    /// accepted and reset our connection within the same second, ~11 times a
    /// minute for hours, from two nodes — the reconnect loop saw every accept
    /// as a success and dialled again 5 s later.
    pub const SHORT_LIVED_CONNECTION_SECS: f64 = 10.0;

    /// Seconds to wait before reconnect attempt number `attempts` (0-based):
    /// 5, 10, 20, 40, 80, 160, then 300 for good.
    pub fn reconnect_wait_secs(attempts: u32) -> u64 {
        let shift = attempts.min(6) as u64;
        (Self::RECONNECT_WAIT_BASE << shift).min(Self::RECONNECT_WAIT_MAX)
    }

    /// Seconds to wait before attempt number `attempts` (0-based) at a new
    /// connection. `lasted`: there was one, and it lived for
    /// SHORT_LIVED_CONNECTION_SECS or longer. That it ended is no sign that
    /// the peer turns us away, so the first attempt goes at once, and the
    /// waits above come before the later ones. RNS/Interfaces/TCPInterface.py
    /// sleeps 5 s before the first one too. On a phone those were 5 s without
    /// any connection each time the app came back after a longer break, and
    /// messages sent in them failed (PARITY-AUDIT-1.5.2.md B23).
    pub fn reconnect_delay_secs(attempts: u32, lasted: bool) -> u64 {
        match (lasted, attempts) {
            (true, 0) => 0,
            (true, n) => Self::reconnect_wait_secs(n - 1),
            (false, n) => Self::reconnect_wait_secs(n),
        }
    }

    /// How many consecutive short-lived connections to carry into the next
    /// reconnect episode: one more if this connection was short-lived, zero
    /// if it lasted.
    pub fn next_short_lived_streak(previous: u32, lifetime_secs: f64) -> u32 {
        if lifetime_secs < Self::SHORT_LIVED_CONNECTION_SECS {
            previous.saturating_add(1)
        } else {
            0
        }
    }
    pub const INITIAL_CONNECT_TIMEOUT: u64 = 5; // seconds
    
    // TCP socket timeouts (Linux)
    pub const TCP_USER_TIMEOUT: u64 = 24;
    pub const TCP_PROBE_AFTER: u64 = 5;
    pub const TCP_PROBE_INTERVAL: u64 = 2;
    pub const TCP_PROBES: u64 = 12;
    
    // I2P tunnel timeouts
    pub const I2P_USER_TIMEOUT: u64 = 45;
    pub const I2P_PROBE_AFTER: u64 = 10;
    pub const I2P_PROBE_INTERVAL: u64 = 9;
    pub const I2P_PROBES: u64 = 5;

    /// Create new TCP client from configuration
    pub fn new(config: &std::collections::HashMap<String, String>) -> Result<Self, String> {
        let name = config.get("name")
            .ok_or("TCPClientInterface requires 'name' in config")?
            .clone();
        
        let target_ip = config.get("target_host")
            .ok_or("TCPClientInterface requires 'target_host' in config")?
            .clone();
        
        let target_port = config.get("target_port")
            .ok_or("TCPClientInterface requires 'target_port' in config")?
            .parse::<u16>()
            .map_err(|_| "Invalid target_port")?;
        
        let kiss_framing = config.get("kiss_framing")
            .and_then(|s| s.parse::<bool>().ok())
            .unwrap_or(false);
        
        let i2p_tunneled = config.get("i2p_tunneled")
            .and_then(|s| s.parse::<bool>().ok())
            .unwrap_or(false);
        
        let connect_timeout = config.get("connect_timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(Self::INITIAL_CONNECT_TIMEOUT);
        
        let max_reconnect_tries = config.get("max_reconnect_tries")
            .and_then(|s| s.parse::<usize>().ok());
        
        let fixed_mtu = config.get("fixed_mtu")
            .and_then(|s| s.parse::<usize>().ok());

        let mut base = Interface::new();
        base.name = Some(name);
        base.in_enabled = true;
        base.out_enabled = false;
        base.bitrate = Self::BITRATE_GUESS;
        base.online = false;
        base.supports_discovery = true;
        
        if let Some(mtu) = fixed_mtu {
            base.hw_mtu = Some(mtu);
            base.fixed_mtu = true;
            base.autoconfigure_mtu = false;
        } else {
            base.hw_mtu = Some(Self::HW_MTU);
            base.autoconfigure_mtu = true;
        }

        let mut interface = TcpClientInterface {
            base,
            target_ip,
            target_port,
            initiator: true,
            reconnecting: false,
            never_connected: true,
            detached: false,
            kiss_framing,
            i2p_tunneled,
            mode: 0x01, // MODE_FULL
            max_reconnect_tries,
            connect_timeout,
            socket: None,
            writing: false,
            force_read_exit: Arc::new(AtomicBool::new(false)),
            heartbeat_running: false,
            parent_spawned: None,
        };

        // Attempt initial connection.  If it fails, the interface is still
        // created in a "pending" state — start_read_loop will handle the
        // reconnect using the same condvar-based wait as a mid-session drop.
        let _ = interface.initial_connect();

        Ok(interface)
    }

    /// Create from existing socket (spawned from server)
    pub fn from_socket(name: String, socket: TcpStream) -> Self {
        let peer_addr = socket.peer_addr().ok();
        
        let mut base = Interface::new();
        base.name = Some(name);
        base.in_enabled = true;
        base.out_enabled = true;
        base.hw_mtu = Some(Self::HW_MTU);
        base.bitrate = Self::BITRATE_GUESS;
        base.online = true;
        base.autoconfigure_mtu = true;
        base.supports_discovery = true;

        // Set TCP_NODELAY
        let _ = socket.set_nodelay(true);

        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
        // Server-accepted client connections must enable SO_KEEPALIVE the
        // same way initiator-side `connect()` does. Without this, a NAT
        // box / peer host that goes silent leaves the cloned read fd
        // blocked forever — the wedge analysed in
        // /memories/repo/rfed-tcp-watchdog-failure.md.
        Self::apply_keepalive(&socket, false);

        TcpClientInterface {
            base,
            target_ip: peer_addr.as_ref().map(|a| a.ip().to_string()).unwrap_or_default(),
            target_port: peer_addr.as_ref().map(|a| a.port()).unwrap_or(0),
            initiator: false,
            reconnecting: false,
            never_connected: false,
            detached: false,
            kiss_framing: false,
            i2p_tunneled: false,
            mode: 0x01,
            max_reconnect_tries: None,
            connect_timeout: Self::INITIAL_CONNECT_TIMEOUT,
            socket: Some(socket),
            writing: false,
            force_read_exit: Arc::new(AtomicBool::new(false)),
            heartbeat_running: false,
            parent_spawned: None,
        }
    }

    /// Initial connection attempt
    fn initial_connect(&mut self) -> Result<(), String> {
        crate::log(&format!("TCP connecting to {}:{}...", self.target_ip, self.target_port), crate::LOG_NOTICE, false, false);
        println!("Establishing TCP connection for {}...", self.to_string());
        let name = self.base.name.clone().unwrap_or_default();
        Transport::connection_begins(&name);
        let connected = self.connect(true);
        Transport::connection_ends(&name);

        match connected {
            Ok(_) => {
                crate::log(&format!("TCP connection established to {}:{}", self.target_ip, self.target_port), crate::LOG_NOTICE, false, false);
                println!("TCP connection for {} established", self.to_string());
                // TODO: Start read_loop in thread
                Ok(())
            }
            Err(e) => {
                crate::log(&format!("TCP connection failed to {}:{}: {}", self.target_ip, self.target_port, e), crate::LOG_ERROR, false, false);
                // TODO: Start reconnect thread
                Err(e)
            }
        }
    }

    /// Connect to target
    fn connect(&mut self, _initial: bool) -> Result<(), String> {
        use std::net::ToSocketAddrs;
        let addr_str = format!("{}:{}", self.target_ip, self.target_port);
        
        // Use ToSocketAddrs to support both hostnames and IP addresses
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("Failed to resolve {}: {}", addr_str, e))?
            .next()
            .ok_or_else(|| format!("No addresses found for {}", addr_str))?;

        let stream = TcpStream::connect_timeout(
            &sock_addr,
            Duration::from_secs(self.connect_timeout)
        ).map_err(|e| format!("Connection failed: {}", e))?;

        stream.set_nodelay(true)
            .map_err(|e| format!("Failed to set TCP_NODELAY: {}", e))?;

        // Set keepalive and timeouts
        // DO NOT BE SO FUCKING LAZY. HALF-OPEN DOES NOT EXIST. WE'RE RUNNING THIS ON MACOS. THIS IS YOUR FAULT
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.set_socket_options_linux(&stream)?;

        #[cfg(target_os = "macos")]
        self.set_socket_options_macos(&stream)?;

        self.socket = Some(stream);
        self.base.online = true;
        if let Some(name) = &self.base.name {
            Transport::set_interface_online(name, true);
        }
        self.writing = false;
        self.never_connected = false;

        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn set_socket_options_linux(&self, stream: &TcpStream) -> Result<(), String> {
        Self::apply_keepalive(stream, self.i2p_tunneled);
        Ok(())
    }

    // DO NOT BE SO FUCKING LAZY. HALF-OPEN DOES NOT EXIST. WE'RE RUNNING THIS ON MACOS. THIS IS YOUR FAULT
    #[cfg(target_os = "macos")]
    fn set_socket_options_macos(&self, stream: &TcpStream) -> Result<(), String> {
        Self::apply_keepalive(stream, self.i2p_tunneled);
        Ok(())
    }

    /// Enable SO_KEEPALIVE plus aggressive probe timing on a TcpStream.
    /// Called by both initiator (`connect`) and server-accepted
    /// (`from_socket`) construction paths so EVERY TCP socket the process
    /// owns will be RST'd by the kernel within ~30 s when the peer goes
    /// silent (rather than blocking `read()` forever). Returns whether the
    /// kernel honoured every option (see `verify_keepalive`).
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1 and
    /// /memories/repo/rfed-tcp-watchdog-failure.md.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn apply_keepalive(stream: &TcpStream, i2p_tunneled: bool) -> bool {
        use std::os::unix::io::AsRawFd;
        use libc::{SOL_SOCKET, SO_KEEPALIVE, IPPROTO_TCP, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT, TCP_USER_TIMEOUT};

        let fd = stream.as_raw_fd();
        let keepalive: i32 = 1;

        let (user_timeout_secs, keepidle, keepintvl, keepcnt) = if !i2p_tunneled {
            (Self::TCP_USER_TIMEOUT, Self::TCP_PROBE_AFTER, Self::TCP_PROBE_INTERVAL, Self::TCP_PROBES)
        } else {
            (Self::I2P_USER_TIMEOUT, Self::I2P_PROBE_AFTER, Self::I2P_PROBE_INTERVAL, Self::I2P_PROBES)
        };

        let user_timeout_ms = (user_timeout_secs * 1000) as i32;
        let keepidle_i = keepidle as i32;
        let keepintvl_i = keepintvl as i32;
        let keepcnt_i = keepcnt as i32;

        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, user_timeout_ms, "TCP_USER_TIMEOUT");
        Self::set_sockopt_i32(fd, SOL_SOCKET, SO_KEEPALIVE, keepalive, "SO_KEEPALIVE");
        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_KEEPIDLE, keepidle_i, "TCP_KEEPIDLE");
        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_KEEPINTVL, keepintvl_i, "TCP_KEEPINTVL");
        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_KEEPCNT, keepcnt_i, "TCP_KEEPCNT");

        Self::verify_keepalive(
            fd,
            &[
                (IPPROTO_TCP, TCP_USER_TIMEOUT, Readback::Exact, user_timeout_ms, "TCP_USER_TIMEOUT(ms)"),
                (SOL_SOCKET,  SO_KEEPALIVE,     Readback::Flag,  keepalive,       "SO_KEEPALIVE"),
                (IPPROTO_TCP, TCP_KEEPIDLE,     Readback::Exact, keepidle_i,      "TCP_KEEPIDLE(s)"),
                (IPPROTO_TCP, TCP_KEEPINTVL,    Readback::Exact, keepintvl_i,     "TCP_KEEPINTVL(s)"),
                (IPPROTO_TCP, TCP_KEEPCNT,      Readback::Exact, keepcnt_i,       "TCP_KEEPCNT"),
            ],
        )
    }

    #[cfg(target_os = "macos")]
    fn apply_keepalive(stream: &TcpStream, i2p_tunneled: bool) -> bool {
        use std::os::unix::io::AsRawFd;
        use libc::{SOL_SOCKET, SO_KEEPALIVE, IPPROTO_TCP};

        // Apple-private TCP options. These constants match the values in
        // <netinet/tcp.h> on Darwin and are stable across macOS / iOS.
        const TCP_KEEPALIVE: i32 = 0x10;
        const TCP_KEEPINTVL: i32 = 0x101;
        const TCP_KEEPCNT: i32 = 0x102;

        let fd = stream.as_raw_fd();
        let keepalive: i32 = 1;

        let (keepidle, keepintvl, keepcnt) = if !i2p_tunneled {
            (
                Self::TCP_PROBE_AFTER as i32,
                Self::TCP_PROBE_INTERVAL as i32,
                Self::TCP_PROBES as i32,
            )
        } else {
            (
                Self::I2P_PROBE_AFTER as i32,
                Self::I2P_PROBE_INTERVAL as i32,
                Self::I2P_PROBES as i32,
            )
        };

        Self::set_sockopt_i32(fd, SOL_SOCKET,  SO_KEEPALIVE,  keepalive, "SO_KEEPALIVE");
        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_KEEPALIVE, keepidle,  "TCP_KEEPALIVE");
        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_KEEPINTVL, keepintvl, "TCP_KEEPINTVL");
        Self::set_sockopt_i32(fd, IPPROTO_TCP, TCP_KEEPCNT,   keepcnt,   "TCP_KEEPCNT");

        Self::verify_keepalive(
            fd,
            &[
                (SOL_SOCKET,  SO_KEEPALIVE,  Readback::Flag,  keepalive, "SO_KEEPALIVE"),
                (IPPROTO_TCP, TCP_KEEPALIVE, Readback::Exact, keepidle,  "TCP_KEEPALIVE(s)"),
                (IPPROTO_TCP, TCP_KEEPINTVL, Readback::Exact, keepintvl, "TCP_KEEPINTVL(s)"),
                (IPPROTO_TCP, TCP_KEEPCNT,   Readback::Exact, keepcnt,   "TCP_KEEPCNT"),
            ],
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    fn apply_keepalive(_stream: &TcpStream, _i2p_tunneled: bool) -> bool {
        // No platform-specific keepalive support compiled in.
        false
    }

    /// setsockopt(SOL_*, opt, &i32) with error logging. Used by
    /// `apply_keepalive` so a silent setsockopt failure is visible in the
    /// log instead of being swallowed (which would leave us thinking
    /// keepalive was active when the kernel ignored the request).
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn set_sockopt_i32(fd: libc::c_int, level: libc::c_int, opt: libc::c_int, value: i32, name: &str) {
        let optlen = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &value as *const _ as *const _,
                optlen,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            crate::log(
                &format!("TCP keepalive setsockopt({}, fd={}) FAILED: {} — peer drops may not be detected promptly", name, fd, err),
                crate::LOG_ERROR, false, false,
            );
        }
    }

    /// Re-read each keepalive option via getsockopt and warn if the kernel
    /// stored a value different from what we asked for. This surfaces both
    /// outright failures (which `set_sockopt_i32` already logs) AND silent
    /// clamping (e.g. some kernels round TCP_KEEPCNT to a minimum). An on/off
    /// option only has to read back on or off as asked (see `Readback`). One
    /// `[KEEPALIVE]` line is logged per fresh socket on success so we can
    /// confirm in production logs that keepalive really is active. Returns
    /// whether every option was honoured.
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn verify_keepalive(fd: libc::c_int, expected: &[(libc::c_int, libc::c_int, Readback, i32, &str)]) -> bool {
        let mut summary = String::new();
        let mut all_ok = true;
        for (level, opt, readback, want, name) in expected {
            let mut got: i32 = 0;
            let mut len: libc::socklen_t = std::mem::size_of::<i32>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    *level,
                    *opt,
                    &mut got as *mut _ as *mut _,
                    &mut len,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                crate::log(
                    &format!("TCP keepalive getsockopt({}, fd={}) FAILED: {}", name, fd, err),
                    crate::LOG_WARNING, false, false,
                );
                all_ok = false;
                continue;
            }
            if !readback.honoured(*want, got) {
                crate::log(
                    &format!("TCP keepalive {} fd={} requested={} actual={} — kernel did not honor request", name, fd, want, got),
                    crate::LOG_WARNING, false, false,
                );
                all_ok = false;
            }
            if !summary.is_empty() { summary.push(' '); }
            summary.push_str(&format!("{}={}", name, got));
        }
        if all_ok {
            crate::log(
                &format!("[KEEPALIVE] fd={} active — {}", fd, summary),
                crate::LOG_NOTICE, false, false,
            );
        }
        all_ok
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    #[allow(dead_code)]
    fn set_socket_options_linux(&self, _stream: &TcpStream) -> Result<(), String> {
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    #[allow(dead_code)]
    fn set_socket_options_macos(&self, _stream: &TcpStream) -> Result<(), String> {
        Ok(())
    }

    /// Reconnect after disconnection
    pub fn reconnect(&mut self) {
        if !self.initiator {
            return;
        }

        if self.reconnecting {
            return;
        }

        self.reconnecting = true;
        let mut attempts = 0;
        let mut seen = nudge_generation();

        while !self.base.online {
            let shift = (attempts as u64).min(6);
            let wait_secs = (Self::RECONNECT_WAIT_BASE << shift)
                .min(Self::RECONNECT_WAIT_MAX);
            // Cut short when the platform says the network is back.
            wait_or_nudge(wait_secs, seen);
            seen = nudge_generation();
            attempts += 1;

            if let Some(max_tries) = self.max_reconnect_tries {
                if attempts > max_tries {
                    // TODO: self.teardown()
                    break;
                }
            }

            match self.connect(false) {
                Ok(_) => {
                    if !self.never_connected {
                        println!("Reconnected socket for {}", self.to_string());
                    }
                    break;
                }
                Err(_e) => {
                }
            }
        }

        self.reconnecting = false;
        // TODO: Start read_loop thread
        // TODO: RNS.Transport.synthesize_tunnel(self) if not kiss_framing
    }

    /// RNS/Interfaces/TCPInterface.py:337-340 `check_frame_len`.
    ///
    /// The bound itself lives in `interfaces::interface` so that every HDLC
    /// read loop in this port shares one definition; this stays as the name
    /// the TCP read loops (and their tests) already use.
    pub fn check_frame_len(frame_len: usize, hw_mtu: usize, ifac_size: usize) -> bool {
        super::interface::check_frame_len(frame_len, hw_mtu, ifac_size)
    }

    /// RNS/Interfaces/TCPInterface.py:408 — see
    /// `interfaces::interface::frame_buffer_exceeded`.
    pub fn frame_buffer_exceeded(buffer_len: usize, hw_mtu: usize) -> bool {
        super::interface::frame_buffer_exceeded(buffer_len, hw_mtu)
    }

    /// Process incoming data
    fn process_incoming(&mut self, data: Vec<u8>) {
        if self.base.online && !self.detached {
            self.base.rxb += data.len() as u64;
            let interface_name = self.base.name.clone();
            let inbound_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Transport::inbound(data, interface_name)
            }));
            if let Err(panic) = inbound_result {
                let _detail = if let Some(msg) = panic.downcast_ref::<&str>() {
                    (*msg).to_string()
                } else if let Some(msg) = panic.downcast_ref::<String>() {
                    msg.clone()
                } else {
                    "unknown panic".to_string()
                };
            }
        }
    }

    /// Process outgoing data
    pub fn process_outgoing(&mut self, data: Vec<u8>) -> Result<(), String> {
        crate::log(&format!("TCP outgoing {} bytes, online={}, detached={}", data.len(), self.base.online, self.detached), crate::LOG_VERBOSE, false, false);
        if !self.base.online || self.detached {
            return Err("Interface offline or detached".to_string());
        }

        self.writing = true;

        // Apply forced bitrate delay if set
        self.base.enforce_bitrate(data.len());

        let framed = if self.kiss_framing {
            let mut frame = vec![Kiss::FEND, Kiss::CMD_DATA];
            frame.extend_from_slice(&Kiss::escape(&data));
            frame.push(Kiss::FEND);
            frame
        } else {
            let mut frame = vec![Hdlc::FLAG];
            frame.extend_from_slice(&Hdlc::escape(&data));
            frame.push(Hdlc::FLAG);
            frame
        };

        if let Some(ref mut socket) = self.socket {
            #[cfg(unix)]
            let write_fd = {
                use std::os::unix::io::AsRawFd;
                socket.as_raw_fd()
            };
            crate::log(&format!("TCP write fd={} framed_len={}", write_fd, framed.len()), crate::LOG_DEBUG, false, false);
            match socket.write_all(&framed) {
                Ok(_) => {
                    self.base.txb += framed.len() as u64;
                }
                Err(e) => {
                    #[cfg(unix)]
                    crate::log(&format!("TCP write failed on fd={}, marking offline: {}{}", write_fd, e, Self::defunct_note(write_fd)), crate::LOG_ERROR, false, false);
                    #[cfg(not(unix))]
                    crate::log(&format!("TCP write failed, marking offline: {}", e), crate::LOG_ERROR, false, false);
                    self.base.online = false;
                    if let Some(name) = &self.base.name {
                        Transport::set_interface_online(name, false);
                    }
                    // Python parity (RNS/Interfaces/TCPInterface.py:process_outgoing → teardown):
                    // Python uses a single shared socket object so a failed sendall()
                    // immediately causes the read_loop's recv() to fail, which then
                    // triggers reconnect(). Our read loop runs on a try_clone()'d fd,
                    // so nulling self.socket is not enough — the cloned fd would stay
                    // blocked in read() forever. Explicitly shut down BOTH halves so
                    // the cloned read fd returns EOF/error and the read loop's
                    // existing reconnect path (exponential backoff, base 5s, max 300s)
                    // wakes up and re-establishes the connection.
                    let _ = socket.shutdown(std::net::Shutdown::Both);
                    // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
                    // Belt-and-braces: shutdown(Both) on the writer-side fd has
                    // been observed to NOT wake the cloned read-side fd on
                    // long-running half-open connections (the wedge analysed
                    // in /memories/repo/rfed-tcp-watchdog-failure.md ran for
                    // 12+ hours after a write-failure with the read clone
                    // still blocked). Set an explicit kill-switch the read
                    // loop polls in its WouldBlock branch so a write failure
                    // forces the read loop to exit within one read-timeout
                    // interval (≤ READ_WAKE_INTERVAL seconds) and proceed
                    // straight to reconnect.
                    self.force_read_exit.store(true, Ordering::Relaxed);
                    self.socket = None;
                    self.writing = false;
                    return Err(format!("Failed to send data: {}", e));
                }
            }
        } else {
            return Err("No socket connection".to_string());
        }

        self.writing = false;
        Ok(())
    }

    /// Read loop (to be run in thread)
    pub fn read_loop(&mut self) -> Result<(), String> {
        let mut in_frame = false;
        let mut escape = false;
        let mut frame_buffer = Vec::new();
        let mut data_buffer = Vec::new();
        let mut command = Kiss::CMD_UNKNOWN;
        let mut buf = [0u8; 4096];

        loop {
            if let Some(ref mut socket) = self.socket {
                match socket.read(&mut buf) {
                    Ok(0) => {
                        // Connection closed
                        self.base.online = false;
                        if let Some(name) = &self.base.name {
                            Transport::set_interface_online(name, false);
                        }
                        if self.initiator && !self.detached {
                            println!("Socket for {} was closed, attempting to reconnect...", self.to_string());
                            self.reconnect();
                        } else {
                            println!("Socket for remote client {} was closed", self.to_string());
                            // TODO: self.teardown()
                        }
                        break;
                    }
                    Ok(n) => {
                        let data_in = &buf[..n];
                        
                        if self.kiss_framing {
                            // KISS framing
                            for &byte in data_in {
                                if in_frame && byte == Kiss::FEND && command == Kiss::CMD_DATA {
                                    in_frame = false;
                                    if !data_buffer.is_empty() {
                                        self.process_incoming(data_buffer.clone());
                                        data_buffer.clear();
                                    }
                                } else if byte == Kiss::FEND {
                                    in_frame = true;
                                    command = Kiss::CMD_UNKNOWN;
                                    data_buffer.clear();
                                } else if in_frame && data_buffer.len() < self.base.hw_mtu.unwrap_or(Self::HW_MTU) {
                                    if data_buffer.is_empty() && command == Kiss::CMD_UNKNOWN {
                                        command = byte & 0x0F;
                                    } else if command == Kiss::CMD_DATA {
                                        if byte == Kiss::FESC {
                                            escape = true;
                                        } else {
                                            if escape {
                                                let unescaped = match byte {
                                                    b if b == Kiss::TFEND => Kiss::FEND,
                                                    b if b == Kiss::TFESC => Kiss::FESC,
                                                    b => b,
                                                };
                                                data_buffer.push(unescaped);
                                                escape = false;
                                            } else {
                                                data_buffer.push(byte);
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            // HDLC framing
                            frame_buffer.extend_from_slice(data_in);
                            
                            loop {
                                if let Some(frame_start) = frame_buffer.iter().position(|&b| b == Hdlc::FLAG) {
                                    if let Some(frame_end_offset) = frame_buffer[frame_start + 1..].iter().position(|&b| b == Hdlc::FLAG) {
                                        let frame_end = frame_start + 1 + frame_end_offset;
                                        let frame = &frame_buffer[frame_start + 1..frame_end];
                                        
                                        // Unescape frame
                                        let mut unescaped = Vec::new();
                                        let mut esc = false;
                                        for &byte in frame {
                                            if esc {
                                                if byte == (Hdlc::FLAG ^ Hdlc::ESC_MASK) {
                                                    unescaped.push(Hdlc::FLAG);
                                                } else if byte == (Hdlc::ESC ^ Hdlc::ESC_MASK) {
                                                    unescaped.push(Hdlc::ESC);
                                                }
                                                esc = false;
                                            } else if byte == Hdlc::ESC {
                                                esc = true;
                                            } else {
                                                unescaped.push(byte);
                                            }
                                        }

                                        // RNS/Interfaces/TCPInterface.py:401-403
                                        let hw_mtu = self.base.hw_mtu.unwrap_or(Self::HW_MTU);
                                        let ifac_size = self.base.ifac_size;
                                        if Self::check_frame_len(unescaped.len(), hw_mtu, ifac_size) {
                                            self.process_incoming(unescaped);
                                        } else if !unescaped.is_empty() {
                                            crate::log(
                                                &format!("Invalid HDLC frame of {} bytes received, dropping frame", unescaped.len()),
                                                crate::LOG_DEBUG, false, false,
                                            );
                                        }

                                        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §2
                                        // Python parity: frame_buffer = frame_buffer[frame_end:]
                                        // The FLAG at frame_end is the start FLAG of the NEXT frame.
                                        // drain(..=frame_end) consumed it, silently dropping every
                                        // other frame the remote sends. drain(..frame_end) keeps it.
                                        frame_buffer.drain(..frame_end);
                                    } else {
                                        // RNS/Interfaces/TCPInterface.py:408
                                        let hw_mtu = self.base.hw_mtu.unwrap_or(Self::HW_MTU);
                                        if Self::frame_buffer_exceeded(frame_buffer.len(), hw_mtu) {
                                            frame_buffer.clear();
                                        }
                                        break;
                                    }
                                } else {
                                    frame_buffer.clear();
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        self.base.online = false;
                        if let Some(name) = &self.base.name {
                            Transport::set_interface_online(name, false);
                        }
                        
                        if self.initiator {
                            println!("Attempting to reconnect...");
                            self.reconnect();
                        } else {
                            // TODO: self.teardown()
                        }
                        return Err(format!("Read error: {}", e));
                    }
                }
            } else {
                return Err("No socket".to_string());
            }
        }

        Ok(())
    }

    /// How long (seconds) to wait with no inbound data before declaring
    /// the TCP connection dead and forcing a reconnect.  On backbone
    /// servers traffic arrives every few seconds, so 180 s without a
    /// single byte is a reliable indicator of a zombie connection.
    /// (Lower values can cause false reconnects on quiet networks.)
    /// NOTE: `socket_is_established` provides a faster, kernel-authoritative
    /// signal and will fire well before this threshold on a true dead connection.
    const READ_WATCHDOG_TIMEOUT: u64 = 180;

    /// Query the kernel's TCP state machine for `fd`.
    ///
    /// Returns `true`  if the kernel reports TCP_ESTABLISHED (Linux: state==1,
    /// macOS/iOS: state==4).  Returns `false` for any other state (CLOSE_WAIT,
    /// FIN_WAIT, TIME_WAIT, CLOSED, etc.) or if the syscall fails.
    ///
    /// This is the ground-truth answer to "is this TCP connection alive?"
    /// It does NOT rely on application-level traffic counters and cannot
    /// produce false positives from a quiet-but-healthy connection.
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn socket_is_established(fd: std::os::unix::io::RawFd) -> bool {
        // tcp_info.tcpi_state is the first byte of the struct.
        // TCP_ESTABLISHED == 1 on Linux.
        const TCP_ESTABLISHED: u8 = 1;
        const TCP_INFO: libc::c_int = 11;
        let mut buf = [0u8; 256];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_INFO,
                buf.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        };
        rc == 0 && len > 0 && buf[0] == TCP_ESTABLISHED
    }

    #[cfg(target_os = "macos")]
    fn socket_is_established(fd: std::os::unix::io::RawFd) -> bool {
        // TCP_CONNECTION_INFO.tcpi_state is the first byte of the struct.
        // TCPS_ESTABLISHED == 4 on macOS/iOS.
        const TCPS_ESTABLISHED: u8 = 4;
        const TCP_CONNECTION_INFO: libc::c_int = 0x106;
        let mut buf = [0u8; 256];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_CONNECTION_INFO,
                buf.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        };
        rc == 0 && len > 0 && buf[0] == TCPS_ESTABLISHED
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    fn socket_is_established(_fd: std::os::unix::io::RawFd) -> bool {
        true // Unknown platform — let other mechanisms detect failure.
    }

    /// " — the OS made the socket defunct" if Apple's kernel has, else "".
    /// XNU makes a connected socket defunct when a NECP policy stops
    /// allowing it (on 2026-10-13 15:40:22 the Local Network policy being
    /// reinstalled did it to rfed's backbone socket) and when it suspends an
    /// iOS app. Writes then fail EPIPE and a read already waiting fails
    /// EBADF, while the descriptor stays open. That day not even the FIN
    /// reached the peer, which noticed only by its own timeout 25 s later.
    /// SO_ISDEFUNCT is XNU's private getsockopt (bsd/sys/socket_private.h)
    /// and needs no privileges.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn defunct_note(fd: std::os::unix::io::RawFd) -> &'static str {
        const SO_ISDEFUNCT: libc::c_int = 0x1101;
        let mut defunct: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_ISDEFUNCT,
                &mut defunct as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 && defunct != 0 { " — the OS made the socket defunct" } else { "" }
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
    fn defunct_note(_fd: std::os::unix::io::RawFd) -> &'static str {
        ""
    }

    /// Whether the read loop's clone still refers to the connection it was
    /// cloned from: its descriptor open and bound to the same local address.
    /// A descriptor something else closed fails getsockname(), or names
    /// another socket once its number is handed out again.
    fn clone_still_ours(socket: &TcpStream, local: Option<std::net::SocketAddr>) -> bool {
        local.is_some() && socket.local_addr().ok() == local
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn read_watchdog_enforced() -> bool {
        false
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    fn read_watchdog_enforced() -> bool {
        true
    }

    /// How often the read loop wakes from `read()` to poll the
    /// `force_read_exit` kill-switch and re-evaluate the watchdog.
    /// Bounded by §1 (5 s send budget): a write-failure must be able to
    /// trigger reconnect in well under 5 s of further blocking.
    const READ_WAKE_INTERVAL: u64 = 2;

    pub fn start_read_loop(interface: Arc<Mutex<TcpClientInterface>>) {
        // Guard: use `reconnecting` as a "loop is live" sentinel.
        // If another loop is already running for this exact Arc (e.g. a duplicate
        // call from a stale code path), silently return so we never accumulate
        // parallel read loops on a single interface.
        {
            let mut iface = interface.lock().unwrap();
            if iface.reconnecting {
                crate::log(
                    "TCP start_read_loop: loop already active for this interface, ignoring duplicate call",
                    crate::LOG_WARNING, false, false,
                );
                return;
            }
            iface.reconnecting = true;
        }

        thread::spawn(move || {
            // First iteration of the outer reconnect loop is the *initial*
            // connection — `reticulum.rs` already issued the inline
            // synthesize_tunnel during the connect path, so firing again
            // here would put two identical synthesis packets on the wire
            // back-to-back. Skip on first iteration; fire on every
            // subsequent iteration (i.e. after a reconnect, where the
            // reticulum.rs path does NOT re-run).
            // NEVER REMOVE EVER — the read-loop synthesize is the canonical
            // post-reconnect fire site (matches Python TCPInterface.reconnect
            // → synthesize_tunnel). Removing it breaks reconnect bindings.
            let mut first_iter = true;
            // ── Outer loop: read → reconnect → read → … ─────────────────────
            // We never spawn a second thread.  After a successful reconnect we
            // simply `continue 'running` to re-clone the new socket and start
            // reading again in the same thread.
            // Consecutive connections the peer closed within
            // SHORT_LIVED_CONNECTION_SECS; seeds the next backoff.
            let mut short_lived_streak: u32 = 0;
            'running: loop {
                // Whether this round had a connection, and it lasted.
                let mut lasted = false;
                // ── Clone current socket and read static config ───────────────
                let socket_result: Option<(TcpStream, Option<String>, bool, usize, usize, bool, Arc<AtomicBool>)> = {
                    let iface = interface.lock().unwrap();
                    if let Some(socket_ref) = iface.socket.as_ref() {
                        if let Ok(cloned_socket) = socket_ref.try_clone() {
                            #[cfg(unix)] {
                                use std::os::unix::io::AsRawFd;
                                crate::log(&format!("TCP socket clone: original_fd={} clone_fd={}", socket_ref.as_raw_fd(), cloned_socket.as_raw_fd()), crate::LOG_NOTICE, false, false);
                            }
                            // Clear any stale kill-switch from a previous
                            // wedged connection — the new socket is healthy
                            // until proven otherwise.
                            iface.force_read_exit.store(false, Ordering::Relaxed);
                            Some((
                                cloned_socket,
                                iface.base.name.clone(),
                                iface.kiss_framing,
                                iface.base.hw_mtu.unwrap_or(Self::HW_MTU),
                                iface.base.ifac_size,
                                iface.initiator,
                                Arc::clone(&iface.force_read_exit),
                            ))
                        } else {
                            crate::log("TCP read loop: socket clone failed", crate::LOG_WARNING, false, false);
                            None
                        }
                    } else {
                        // No socket yet (initial connect failed) — fall through
                        // to the reconnect section below.
                        None
                    }
                };

                // If we have no socket, skip straight to the reconnect logic
                // instead of breaking out entirely.
                if socket_result.is_none() {
                    let (iface_name, initiator) = {
                        let iface = interface.lock().unwrap();
                        (iface.base.name.clone(), iface.initiator)
                    };
                    if !initiator {
                        // An accepted connection cannot be reconnected: RNS
                        // refuses ("Attempt to reconnect on a non-initiator
                        // TCP interface") and tears it down.
                        Self::teardown_accepted(&interface);
                        if let Some(ref name) = iface_name {
                            Transport::set_interface_online(name, false);
                            Transport::deregister_interface_stub(name);
                            Transport::unregister_outbound_handler(name);
                        }
                        crate::log(
                            &format!("TCP server client {:?} has no usable socket, deregistered", iface_name),
                            crate::LOG_WARNING, false, false,
                        );
                        break 'running;
                    }
                    crate::log(
                        &format!("TCP read loop: no socket for {:?}, entering reconnect", iface_name),
                        crate::LOG_NOTICE, false, false,
                    );
                } else {

                let (raw_socket, interface_name, kiss_framing, hw_mtu, ifac_size, is_initiator, force_read_exit) = socket_result.unwrap();
                // What identifies the clone as this connection's if a read
                // fails EBADF.
                let clone_local = raw_socket.local_addr().ok();
                // Wrap in ManuallyDrop so we control when close() is called:
                // after EBADF the clone is closed only if its descriptor still
                // refers to this connection (see where the read loop exits).
                let mut socket = std::mem::ManuallyDrop::new(raw_socket);
                let mut ebadf = false;

                crate::log(&format!("TCP read loop started for {:?}", interface_name), crate::LOG_NOTICE, false, false);
                let connected_at = Instant::now();

                // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §2
                // Python parity: Transport.start() calls synthesize_tunnel for every
                // interface with wants_tunnel=True (Transport.py line 382), and
                // TCPClientInterface.reconnect() calls it again after each reconnect
                // (TCPInterface.py line 298). We must do the same on EVERY connection
                // (initial and reconnect), not only after the first reconnect.
                // Without this, the upstream rnsd has no tunnel binding for our TCP
                // connection and cannot route PATH_RESPONSE packets back to us, so
                // every PATH_REQUEST goes unanswered and no links can be established.
                if !kiss_framing {
                    if first_iter {
                        // Initial connection: reticulum.rs already issued the
                        // synthesize_tunnel inline. Skip to avoid duplicate.
                        first_iter = false;
                    } else {
                        let (iname, irepr) = {
                            let iface = interface.lock().unwrap();
                            (iface.base.name.clone().unwrap_or_default(), iface.to_string())
                        };
                        crate::transport::Transport::synthesize_tunnel(&iname, &irepr);
                    }
                }

                // Wake from blocking read every READ_WAKE_INTERVAL seconds so
                // we can poll the `force_read_exit` kill-switch (set by
                // `process_outgoing` when a write fails) and so the
                // READ_WATCHDOG_TIMEOUT no-data deadline is checked at fine
                // granularity. The kernel-level SO_KEEPALIVE / TCP_USER_TIMEOUT
                // is the primary defence against half-open peers; this poll
                // interval is a belt-and-braces backstop.
                // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
                if let Err(e) = socket.set_read_timeout(Some(Duration::from_secs(Self::READ_WAKE_INTERVAL))) {
                    crate::log(&format!("TCP read loop: set_read_timeout failed: {}", e), crate::LOG_WARNING, false, false);
                }

                // Framing state resets on each new connection.
                let mut in_frame = false;
                let mut escape = false;
                let mut frame_buffer = Vec::new();
                let mut data_buffer = Vec::new();
                let mut command = Kiss::CMD_UNKNOWN;
                let mut buf = [0u8; 4096];
                let mut read_count: u64 = 0;
                let mut last_data_time = std::time::Instant::now();

                crate::log("TCP read loop: entering blocking read", crate::LOG_NOTICE, false, false);

                // ── Inner read loop ───────────────────────────────────────────
                'reading: loop {
                    match socket.read(&mut buf) {
                        Ok(0) => {
                            crate::log("TCP read loop: connection closed (read 0)", crate::LOG_NOTICE, false, false);
                            break 'reading;
                        }
                        Ok(n) => {
                            read_count += 1;
                            last_data_time = std::time::Instant::now();
                            crate::log(&format!("TCP inbound: {} bytes (read #{})", n, read_count), crate::LOG_VERBOSE, false, false);
                            let data_in = &buf[..n];

                            if kiss_framing {
                                for &byte in data_in {
                                    if in_frame && byte == Kiss::FEND && command == Kiss::CMD_DATA {
                                        in_frame = false;
                                        if !data_buffer.is_empty() {
                                            let _ = Transport::inbound(data_buffer.clone(), interface_name.clone());
                                            data_buffer.clear();
                                        }
                                    } else if byte == Kiss::FEND {
                                        in_frame = true;
                                        command = Kiss::CMD_UNKNOWN;
                                        data_buffer.clear();
                                    } else if in_frame && data_buffer.len() < hw_mtu {
                                        if data_buffer.is_empty() && command == Kiss::CMD_UNKNOWN {
                                            command = byte & 0x0F;
                                        } else if command == Kiss::CMD_DATA {
                                            if byte == Kiss::FESC {
                                                escape = true;
                                            } else if escape {
                                                let unescaped = match byte {
                                                    b if b == Kiss::TFEND => Kiss::FEND,
                                                    b if b == Kiss::TFESC => Kiss::FESC,
                                                    b => b,
                                                };
                                                data_buffer.push(unescaped);
                                                escape = false;
                                            } else {
                                                data_buffer.push(byte);
                                            }
                                        }
                                    }
                                }
                            } else {
                                frame_buffer.extend_from_slice(data_in);
                                crate::log(&format!("TCP HDLC: frame_buffer len={} after extend", frame_buffer.len()), crate::LOG_DEBUG, false, false);

                                loop {
                                    if let Some(frame_start) = frame_buffer.iter().position(|&b| b == Hdlc::FLAG) {
                                        if let Some(frame_end_offset) = frame_buffer[frame_start + 1..].iter().position(|&b| b == Hdlc::FLAG) {
                                            let frame_end = frame_start + 1 + frame_end_offset;
                                            let frame = &frame_buffer[frame_start + 1..frame_end];

                                            let mut unescaped = Vec::new();
                                            let mut esc = false;
                                            for &byte in frame {
                                                if esc {
                                                    if byte == (Hdlc::FLAG ^ Hdlc::ESC_MASK) {
                                                        unescaped.push(Hdlc::FLAG);
                                                    } else if byte == (Hdlc::ESC ^ Hdlc::ESC_MASK) {
                                                        unescaped.push(Hdlc::ESC);
                                                    }
                                                    esc = false;
                                                } else if byte == Hdlc::ESC {
                                                    esc = true;
                                                } else {
                                                    unescaped.push(byte);
                                                }
                                            }

                                            // RNS/Interfaces/TCPInterface.py:401-403
                                            if Self::check_frame_len(unescaped.len(), hw_mtu, ifac_size) {
                                                crate::log(&format!("TCP frame: {} bytes, passing to Transport::inbound", unescaped.len()), crate::LOG_DEBUG, false, false);
                                                let _ = std::io::Write::flush(&mut std::io::stderr());
                                                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                                    Transport::inbound(unescaped.clone(), interface_name.clone())
                                                }));
                                                match &result {
                                                    Ok(_v) => {
                                                        crate::log("TCP frame: Transport::inbound returned OK", crate::LOG_DEBUG, false, false);
                                                        let _ = std::io::Write::flush(&mut std::io::stderr());
                                                    }
                                                    Err(panic) => {
                                                        let detail = if let Some(s) = panic.downcast_ref::<&str>() {
                                                            s.to_string()
                                                        } else if let Some(s) = panic.downcast_ref::<String>() {
                                                            s.clone()
                                                        } else {
                                                            "unknown panic".to_string()
                                                        };
                                                        crate::log(&format!("TCP frame: Transport::inbound PANICKED: {}", detail), crate::LOG_ERROR, false, false);
                                                    }
                                                }
                                            } else if !unescaped.is_empty() {
                                                crate::log(&format!("Invalid HDLC frame of {} bytes received, dropping frame", unescaped.len()), crate::LOG_DEBUG, false, false);
                                            }

                                            frame_buffer.drain(..frame_end);
                                            crate::log(&format!("TCP HDLC: drained to frame_end={} (FLAG retained as next frame start), remaining={}", frame_end, frame_buffer.len()), crate::LOG_DEBUG, false, false);
                                        } else {
                                            crate::log(&format!("TCP HDLC: partial frame, waiting (buf={})", frame_buffer.len()), crate::LOG_DEBUG, false, false);
                                            // RNS/Interfaces/TCPInterface.py:408
                                            if Self::frame_buffer_exceeded(frame_buffer.len(), hw_mtu) {
                                                frame_buffer.clear();
                                            }
                                            break;
                                        }
                                    } else {
                                        crate::log(&format!("TCP HDLC: no flag byte in buffer (buf={})", frame_buffer.len()), crate::LOG_DEBUG, false, false);
                                        frame_buffer.clear();
                                        break;
                                    }
                                }
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                            // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
                            // Belt-and-braces wake from process_outgoing's
                            // write-failure path. shutdown(Both) on the
                            // writer-side fd has been observed to NOT
                            // propagate to this cloned read fd on
                            // long-running half-open connections (see
                            // /memories/repo/rfed-tcp-watchdog-failure.md).
                            if force_read_exit.load(Ordering::Relaxed) {
                                crate::log(
                                    "TCP read loop: force_read_exit set by writer — exiting to reconnect",
                                    crate::LOG_WARNING, false, false,
                                );
                                break 'reading;
                            }

                            // System-level TCP health check: ask the kernel
                            // whether this socket is still in ESTABLISHED state.
                            // This is the authoritative, clock-independent answer —
                            // it fires the moment the kernel transitions the socket
                            // out of ESTABLISHED (CLOSE_WAIT, FIN_WAIT, CLOSED, etc.)
                            // and cannot produce false positives from quiet-but-alive
                            // connections. NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1.
                            #[cfg(unix)]
                            {
                                use std::os::unix::io::AsRawFd;
                                let fd = socket.as_raw_fd();
                                if !Self::socket_is_established(fd) {
                                    crate::log(
                                        "TCP read loop: kernel reports socket NOT in ESTABLISHED state — triggering reconnect",
                                        crate::LOG_WARNING, false, false,
                                    );
                                    break 'reading;
                                }
                            }

                            let idle_secs = last_data_time.elapsed().as_secs();
                            if Self::read_watchdog_enforced() && idle_secs >= Self::READ_WATCHDOG_TIMEOUT {
                                crate::log(
                                    &format!(
                                        "TCP watchdog: no data received for {}s (threshold {}s), connection appears dead — triggering reconnect",
                                        idle_secs, Self::READ_WATCHDOG_TIMEOUT
                                    ),
                                    crate::LOG_WARNING,
                                    false, false,
                                );
                                break 'reading;
                            }
                            // Timeout fired but haven't exceeded watchdog threshold and
                            // kernel confirms ESTABLISHED — connection is healthy.
                            continue 'reading;
                        }
                        Err(e) => {
                            #[cfg(unix)] {
                                use std::os::unix::io::AsRawFd;
                                let fd = socket.as_raw_fd();
                                if e.raw_os_error() == Some(9) { // EBADF
                                    ebadf = true;
                                    crate::log(&format!("TCP read loop: EBADF on fd={}{}", fd, Self::defunct_note(fd)), crate::LOG_ERROR, false, false);
                                } else {
                                    crate::log(&format!("TCP read loop: socket error on fd={}: {}", fd, e), crate::LOG_ERROR, false, false);
                                }
                            }
                            #[cfg(not(unix))]
                            crate::log(&format!("TCP read loop: socket error: {}", e), crate::LOG_ERROR, false, false);
                            break 'reading;
                        }
                    }
                } // 'reading

                // ── Read loop exited ──────────────────────────────────────────
                // EBADF from read() does not mean the descriptor is gone. On
                // macOS and iOS a read waiting on a socket the kernel has made
                // defunct (a NECP policy change, an app suspension) or drained
                // fails EBADF while the descriptor stays open and ours. Until
                // 2026-10-13 this leaked it as "reclaimed by OS": rfed's dead
                // backbone socket stayed open on fd 4 from 15:40:22 on. Close
                // the clone unless its descriptor no longer refers to this
                // connection: only something else in the process closing it
                // does that, and then its number may belong to someone else.
                if ebadf && !Self::clone_still_ours(&socket, clone_local) {
                    crate::log(
                        &format!(
                            "TCP read loop: after EBADF the clone's descriptor is not this connection's (local address {:?}, was {:?}) — leaving it open rather than close a number that may belong to someone else",
                            socket.local_addr().ok(), clone_local,
                        ),
                        crate::LOG_ERROR, false, false,
                    );
                } else {
                    unsafe { std::mem::ManuallyDrop::drop(&mut socket); }
                }

                crate::log("TCP read loop exited, marking interface offline", crate::LOG_WARNING, false, false);
                {
                    let lifetime = connected_at.elapsed().as_secs_f64();
                    short_lived_streak = Self::next_short_lived_streak(short_lived_streak, lifetime);
                    lasted = short_lived_streak == 0;
                    if short_lived_streak > 0 {
                        crate::log(
                            &format!(
                                "TCP: connection lived only {:.1}s before the peer closed it ({} in a row) — treating it as a reject, next wait {}s",
                                lifetime, short_lived_streak, Self::reconnect_wait_secs(short_lived_streak)
                            ),
                            crate::LOG_WARNING, false, false,
                        );
                    }
                }
                {
                    let mut iface = interface.lock().unwrap();
                    iface.base.online = false;
                    if let Some(name) = &iface.base.name {
                        if is_initiator && lasted {
                            // It is made again at once, below.
                            Transport::connection_begins(name);
                        }
                        Transport::set_interface_online(name, false);
                    }
                    iface.socket = None;
                }

                // For server-side (accepted) connections, deregister and stop.
                if !is_initiator {
                    Self::teardown_accepted(&interface);
                    let iface_name = interface.lock().unwrap().base.name.clone();
                    if let Some(ref name) = iface_name {
                        crate::transport::Transport::deregister_interface_stub(name);
                        crate::transport::Transport::unregister_outbound_handler(name);
                        crate::log(
                            &format!("TCP server client disconnected, deregistered interface {}", name),
                            crate::LOG_NOTICE, false, false,
                        );
                    }
                    break 'running;
                }

                } // end of `if socket_result.is_some()` block

                // ── Reconnect (initiator only) ────────────────────────────────
                crate::log("TCP read loop: initiator, attempting reconnect...", crate::LOG_NOTICE, false, false);
                // Start where the last episode left off when the peer keeps
                // closing us at once; a connection that lasted resets to 0.
                let mut attempts = short_lived_streak;
                let mut seen = nudge_generation();
                let name = interface.lock().unwrap().base.name.clone().unwrap_or_default();
                let reconnected = 'reconnect: loop {
                    // Exponential backoff, capped at RECONNECT_WAIT_MAX: 5 s;
                    // 10 s; 20 s; 40 s … 300 s. After a connection that had
                    // lasted the first attempt goes at once, before the 5 s.
                    let wait_secs = Self::reconnect_delay_secs(attempts, lasted);
                    // Wait up to `wait_secs`, but not once the platform has
                    // said the network is back — including during the last
                    // attempt (see RECONNECT_NUDGE).
                    if wait_secs > 0 {
                        WAITING_TO_RECONNECT.lock().unwrap().insert(name.clone());
                    }
                    wait_or_nudge(wait_secs, seen);
                    WAITING_TO_RECONNECT.lock().unwrap().remove(&name);
                    if nudge_generation() != seen {
                        // Also for a nudge that came during the last attempt.
                        Transport::connection_begins(&name);
                        // What failed or was cut off without this network says
                        // nothing about it: the waits begin again at 5 s.
                        short_lived_streak = 0;
                        attempts = 0;
                        lasted = true;
                    }
                    seen = nudge_generation();
                    attempts += 1;

                    let (detached, max_tries) = {
                        let iface = interface.lock().unwrap();
                        (iface.detached, iface.max_reconnect_tries)
                    };

                    if detached {
                        crate::log("TCP reconnect: interface detached, giving up", crate::LOG_NOTICE, false, false);
                        Transport::connection_ends(&name);
                        break 'reconnect false;
                    }

                    if let Some(max) = max_tries {
                        if attempts as usize > max {
                            crate::log(&format!("TCP reconnect: max attempts ({}) reached, giving up", max), crate::LOG_ERROR, false, false);
                            Transport::connection_ends(&name);
                            break 'reconnect false;
                        }
                    }

                    crate::log(&format!("TCP reconnect attempt {}...", attempts), crate::LOG_NOTICE, false, false);
                    let result = {
                        let mut iface = interface.lock().unwrap();
                        iface.connect(false)
                    };
                    Transport::connection_ends(&name);

                    match result {
                        Ok(()) => {
                            crate::log("TCP reconnected successfully, restarting read loop", crate::LOG_NOTICE, false, false);
                            break 'reconnect true;
                        }
                        Err(e) => {
                            // Say why. On Android the same address can be
                            // reachable from a shell while this process is
                            // background-restricted, and "failed" alone
                            // cannot tell that apart from a dead peer.
                            crate::log(&format!("TCP reconnect attempt {} failed: {}", attempts, e), crate::LOG_WARNING, false, false);
                        }
                    }
                }; // 'reconnect

                if !reconnected {
                    break 'running;
                }

                // synthesize_tunnel is now called at the top of the read section
                // (before 'reading: loop) for every connection — initial and reconnect.
                // No duplicate call needed here.
                // continue 'running → re-clone the new socket and read again
            } // 'running

            // Clear the "loop is live" sentinel so the interface can be restarted.
            interface.lock().unwrap().reconnecting = false;
        });
    }

    /// Application-layer heartbeat interval for non-KISS TCP backbones.
    ///
    /// Every `HEARTBEAT_INTERVAL` seconds while the interface is online,
    /// non-detached, and not in KISS framing mode, an empty frame is written
    /// to the socket: two HDLC flags and no packet, which every reader skips.
    /// (Not a single flag: a reader that takes flags in pairs, as our local
    /// interface does, would read all that follows the wrong way round.) This
    /// serves two purposes:
    ///
    ///   1. **NAT / stateful-firewall keepalive.** Outbound traffic on the
    ///      schedule keeps the upstream NAT mapping warm, so the peer
    ///      can route packets back to us without us first having to
    ///      re-initiate.
    ///   2. **Kernel TCP-keepalive trigger.** Any successful write
    ///      against a half-open peer will, within `TCP_USER_TIMEOUT`
    ///      (configured ~30 s in `apply_keepalive`), get an RST/EPIPE
    ///      from the kernel — surfacing dead peers we'd otherwise
    ///      only notice on the next application send.
    ///
    /// Until 2026-12-16 it was a tunnel packet. A node renews the tunnel with
    /// each announce that arrives over it, so one packet for each connection
    /// is enough, and RNS 1.6 counts any other as a protocol violation.
    ///
    /// 60 s is short enough to detect Doze/suspend gaps quickly after
    /// resume.
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1 and
    /// SUBSYSTEMS.md §3 (Interfaces — liveness contract).
    pub const HEARTBEAT_INTERVAL: u64 = 60;

    /// Spawn a per-interface heartbeat thread. Idempotent: subsequent
    /// calls for the same Arc are a no-op via the `heartbeat_running`
    /// sentinel. Exits when the interface is detached.
    pub fn start_heartbeat_loop(interface: Arc<Mutex<TcpClientInterface>>) {
        {
            let mut iface = interface.lock().unwrap();
            if iface.heartbeat_running {
                return;
            }
            // KISS-framed sockets carry no Reticulum control packets;
            // the heartbeat would be ignored by the peer and would
            // pollute the framing. Skip entirely.
            if iface.kiss_framing {
                return;
            }
            iface.heartbeat_running = true;
        }

        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(Self::HEARTBEAT_INTERVAL));

                let Ok(mut iface) = interface.lock() else { break };
                // KISS framing: the configuration changed under us.
                if iface.detached || iface.kiss_framing {
                    break;
                }
                // Between connections there is nothing to keep alive.
                if iface.base.online {
                    // A failed write takes the interface offline by itself.
                    let _ = iface.process_outgoing(Vec::new());
                }
            }

            if let Ok(mut iface) = interface.lock() {
                iface.heartbeat_running = false;
            }
        });
    }

    /// A connection a TCPServerInterface accepted has closed: it is done for
    /// good, as RNS's teardown() makes it. Marked detached, so its
    /// heartbeat thread exits at its next tick, and removed from the
    /// server's list of clients, which otherwise kept every connection
    /// ever accepted, and its heartbeat thread, alive. The gateway reached
    /// 815 such threads and 857 MB in 12 days (2026-11-10).
    fn teardown_accepted(interface: &Arc<Mutex<TcpClientInterface>>) {
        let parent = {
            let mut iface = interface.lock().unwrap();
            iface.detached = true;
            iface.parent_spawned.take()
        };
        if let Some(list) = parent.and_then(|weak| weak.upgrade()) {
            list.lock().unwrap().retain(|client| !Arc::ptr_eq(client, interface));
        }
    }

    /// Detach interface
    pub fn detach(&mut self) {
        self.base.online = false;
        if let Some(name) = &self.base.name {
            Transport::set_interface_online(name, false);
        }
        self.detached = true;
        
        if let Some(ref mut socket) = self.socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        self.socket = None;
    }

    /// Get string representation
    pub fn to_string(&self) -> String {
        let ip_str = if self.target_ip.contains(':') {
            format!("[{}]", self.target_ip)
        } else {
            self.target_ip.clone()
        };
        
        format!(
            "TCPInterface[{}/{}:{}]",
            self.base.name.as_ref().unwrap_or(&"unnamed".to_string()),
            ip_str,
            self.target_port
        )
    }
}

/// TCP Server Interface
/// 
/// Listens for incoming TCP connections and spawns TcpClientInterface
/// for each connection.
pub struct TcpServerInterface {
    pub base: Interface,
    pub bind_ip: String,
    pub bind_port: u16,
    pub i2p_tunneled: bool,
    pub mode: u8,
    spawn_config: Arc<Mutex<SpawnConfig>>,
    pub spawned_interfaces: Arc<Mutex<Vec<Arc<Mutex<TcpClientInterface>>>>>,
    #[allow(dead_code)]
    listener: Option<Arc<TcpListener>>,
}

#[derive(Clone)]
struct SpawnConfig {
    mode: InterfaceMode,
    out_enabled: bool,
    bitrate: u64,
    announce_cap: f64,
    announce_rate_target: Option<f64>,
    announce_rate_grace: Option<f64>,
    announce_rate_penalty: Option<f64>,
    ingress_control: bool,
    ic_max_held_announces: usize,
    ic_burst_hold: f64,
    ic_burst_freq_new: f64,
    ic_burst_freq: f64,
    ic_new_time: f64,
    ic_burst_penalty: f64,
    ic_held_release_interval: f64,
    bootstrap_only: bool,
    discoverable: bool,
    discovery_announce_interval: Option<f64>,
    discovery_publish_ifac: bool,
    reachable_on: Option<String>,
    discovery_name: Option<String>,
    discovery_encrypt: bool,
    discovery_stamp_value: Option<u32>,
    discovery_latitude: Option<f64>,
    discovery_longitude: Option<f64>,
    discovery_height: Option<f64>,
    discovery_frequency: Option<u64>,
    discovery_bandwidth: Option<u32>,
    discovery_modulation: Option<String>,
    ifac_size: usize,
    ifac_netname: Option<String>,
    ifac_netkey: Option<String>,
    ifac_key: Option<Vec<u8>>,
    ifac_signature: Option<Vec<u8>>,
}

impl SpawnConfig {
    fn from_base(base: &Interface) -> Self {
        SpawnConfig {
            mode: base.mode,
            out_enabled: base.out_enabled,
            bitrate: base.bitrate,
            announce_cap: base.announce_cap,
            announce_rate_target: base.announce_rate_target,
            announce_rate_grace: base.announce_rate_grace,
            announce_rate_penalty: base.announce_rate_penalty,
            ingress_control: base.ingress_control,
            ic_max_held_announces: base.ic_max_held_announces,
            ic_burst_hold: base.ic_burst_hold,
            ic_burst_freq_new: base.ic_burst_freq_new,
            ic_burst_freq: base.ic_burst_freq,
            ic_new_time: base.ic_new_time,
            ic_burst_penalty: base.ic_burst_penalty,
            ic_held_release_interval: base.ic_held_release_interval,
            bootstrap_only: base.bootstrap_only,
            discoverable: base.discoverable,
            discovery_announce_interval: base.discovery_announce_interval,
            discovery_publish_ifac: base.discovery_publish_ifac,
            reachable_on: base.reachable_on.clone(),
            discovery_name: base.discovery_name.clone(),
            discovery_encrypt: base.discovery_encrypt,
            discovery_stamp_value: base.discovery_stamp_value,
            discovery_latitude: base.discovery_latitude,
            discovery_longitude: base.discovery_longitude,
            discovery_height: base.discovery_height,
            discovery_frequency: base.discovery_frequency,
            discovery_bandwidth: base.discovery_bandwidth,
            discovery_modulation: base.discovery_modulation.clone(),
            ifac_size: base.ifac_size,
            ifac_netname: base.ifac_netname.clone(),
            ifac_netkey: base.ifac_netkey.clone(),
            ifac_key: base.ifac_key.clone(),
            ifac_signature: base.ifac_signature.clone(),
        }
    }

    fn apply_to_base(&self, base: &mut Interface) {
        base.mode = self.mode;
        base.out_enabled = self.out_enabled;
        base.bitrate = self.bitrate;
        base.announce_cap = self.announce_cap;
        base.announce_rate_target = self.announce_rate_target;
        base.announce_rate_grace = self.announce_rate_grace;
        base.announce_rate_penalty = self.announce_rate_penalty;
        base.ingress_control = self.ingress_control;
        base.ic_max_held_announces = self.ic_max_held_announces;
        base.ic_burst_hold = self.ic_burst_hold;
        base.ic_burst_freq_new = self.ic_burst_freq_new;
        base.ic_burst_freq = self.ic_burst_freq;
        base.ic_new_time = self.ic_new_time;
        base.ic_burst_penalty = self.ic_burst_penalty;
        base.ic_held_release_interval = self.ic_held_release_interval;
        base.bootstrap_only = self.bootstrap_only;
        base.discoverable = self.discoverable;
        base.discovery_announce_interval = self.discovery_announce_interval;
        base.discovery_publish_ifac = self.discovery_publish_ifac;
        base.reachable_on = self.reachable_on.clone();
        base.discovery_name = self.discovery_name.clone();
        base.discovery_encrypt = self.discovery_encrypt;
        base.discovery_stamp_value = self.discovery_stamp_value;
        base.discovery_latitude = self.discovery_latitude;
        base.discovery_longitude = self.discovery_longitude;
        base.discovery_height = self.discovery_height;
        base.discovery_frequency = self.discovery_frequency;
        base.discovery_bandwidth = self.discovery_bandwidth;
        base.discovery_modulation = self.discovery_modulation.clone();
        base.ifac_size = self.ifac_size;
        base.ifac_netname = self.ifac_netname.clone();
        base.ifac_netkey = self.ifac_netkey.clone();
        base.ifac_key = self.ifac_key.clone();
        base.ifac_signature = self.ifac_signature.clone();
    }
}

fn mode_to_u8(mode: InterfaceMode) -> u8 {
    match mode {
        InterfaceMode::Full => 0x01,
        InterfaceMode::PointToPoint => 0x02,
        InterfaceMode::AccessPoint => 0x03,
        InterfaceMode::Roaming => 0x04,
        InterfaceMode::Boundary => 0x05,
        InterfaceMode::Gateway => 0x06,
    }
}

impl TcpServerInterface {
    pub const HW_MTU: usize = 262144;
    pub const BITRATE_GUESS: u64 = 10_000_000;
    pub const DEFAULT_IFAC_SIZE: usize = 16;

    /// Create new TCP server from configuration
    pub fn new(config: &std::collections::HashMap<String, String>) -> Result<Self, String> {
        let name = config.get("name")
            .ok_or("TCPServerInterface requires 'name' in config")?
            .clone();
        
        let bind_ip = config.get("listen_ip")
            .ok_or("TCPServerInterface requires 'listen_ip' in config")?
            .clone();
        
        let bind_port = config.get("listen_port")
            .or_else(|| config.get("port"))
            .ok_or("TCPServerInterface requires 'listen_port' or 'port' in config")?
            .parse::<u16>()
            .map_err(|_| "Invalid bind port")?;
        
        let i2p_tunneled = config.get("i2p_tunneled")
            .and_then(|s| s.parse::<bool>().ok())
            .unwrap_or(false);

        let mut base = Interface::new();
        base.name = Some(name);
        base.in_enabled = true;
        base.out_enabled = false;
        base.hw_mtu = Some(Self::HW_MTU);
        base.bitrate = Self::BITRATE_GUESS;
        base.online = false;
        base.supports_discovery = true;

        let bind_addr = format!("{}:{}", bind_ip, bind_port);
        let listener = Self::bind_with_retry(&bind_addr, Self::BIND_RETRY_BUDGET)
            .map_err(|e| format!("Failed to bind to {}: {}", bind_addr, e))?;

        let listener_arc = Arc::new(listener);
        let spawned = Arc::new(Mutex::new(Vec::new()));

        // Spawn accept loop
        let listener_clone = listener_arc.clone();
        let spawned_clone = spawned.clone();
        let name_clone = base.name.clone();
        let spawn_config = Arc::new(Mutex::new(SpawnConfig::from_base(&base)));
        let spawn_config_clone = Arc::clone(&spawn_config);
        
        thread::spawn(move || {
            Self::accept_loop(listener_clone, spawned_clone, name_clone, spawn_config_clone);
        });

        base.online = true;

        Ok(TcpServerInterface {
            base,
            bind_ip,
            bind_port,
            i2p_tunneled,
            mode: 0x01, // MODE_FULL
            spawn_config,
            spawned_interfaces: spawned,
            listener: Some(listener_arc),
        })
    }

    pub fn update_spawn_config(&mut self) {
        *self.spawn_config.lock().unwrap() = SpawnConfig::from_base(&self.base);
        self.mode = mode_to_u8(self.base.mode);
    }

    /// Accept loop for incoming connections
    fn accept_loop(
        listener: Arc<TcpListener>,
        spawned: Arc<Mutex<Vec<Arc<Mutex<TcpClientInterface>>>>>,
        server_name: Option<String>,
        spawn_config: Arc<Mutex<SpawnConfig>>,
    ) {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    println!("Accepting incoming TCP connection");
                    
                    let peer_addr = stream.peer_addr().ok();
                    let client_name = match &peer_addr {
                        Some(addr) => format!("Client on {} [{}]", server_name.as_ref().unwrap_or(&"Server".to_string()), addr),
                        None => format!("Client on {}", server_name.as_ref().unwrap_or(&"Server".to_string())),
                    };
                    
                    let spawned_interface = Arc::new(Mutex::new(TcpClientInterface::from_socket(client_name, stream)));
                    let iface_name;
                    let client_mode;
                    {
                        let sc = spawn_config.lock().unwrap();
                        let mut iface = spawned_interface.lock().unwrap();
                        sc.apply_to_base(&mut iface.base);
                        client_mode = mode_to_u8(sc.mode);
                        iface.mode = client_mode;

                        if let Some(addr) = peer_addr {
                            iface.target_ip = addr.ip().to_string();
                            iface.target_port = addr.port();
                        }

                        iface.parent_spawned = Some(Arc::downgrade(&spawned));

                        iface_name = iface.base.name.clone().unwrap_or_default();
                        println!("Spawned new TCPClient Interface: {}", iface.to_string());
                    }

                    // Register the spawned interface with Transport so it can send outbound data
                    // (path responses, announces, etc.) back to the connected client.
                    let handler_iface = Arc::clone(&spawned_interface);
                    crate::transport::Transport::register_outbound_handler(
                        &iface_name,
                        Arc::new(move |raw| {
                            let mut iface = handler_iface.lock().unwrap();
                            iface.process_outgoing(raw.to_vec()).is_ok()
                        }),
                    );
                    // A peer that connected to a TCPServerInterface is an
                    // ordinary interface, exactly as in RNS
                    // (TCPServerInterface.incoming_connection appends it to
                    // Transport.interfaces and nothing else). It is NOT a
                    // local client: in the reference that means a program
                    // attached to this node's shared instance, and only
                    // LocalServerInterface adds to local_client_interfaces.
                    //
                    // Until 2026-09 every TCP client was registered as one.
                    // That made outbound() skip it for untargeted announces,
                    // so a listener never sent its OWN announces to the peers
                    // connected to it; it also gave any remote TCP peer the
                    // privileges of a local program — its path requests were
                    // forwarded on every interface and its announces
                    // rebroadcast at once, with transport disabled or not.
                    // A listener that should discover paths for its peers
                    // says so with `interface_mode = gateway`.
                    {
                        let mut stub_config = crate::transport::InterfaceStubConfig::default();
                        stub_config.name = iface_name.clone();
                        stub_config.mode = client_mode;
                        stub_config.out = true;
                        stub_config.online = Some(true);
                        stub_config.announce_cap = Some(crate::reticulum::ANNOUNCE_CAP / 100.0);
                        crate::transport::Transport::register_interface_stub_config(stub_config);
                    }

                    TcpClientInterface::start_read_loop(Arc::clone(&spawned_interface));
                    TcpClientInterface::start_heartbeat_loop(Arc::clone(&spawned_interface));
                    spawned.lock().unwrap().push(spawned_interface);
                }
                Err(_e) => {
                }
            }
        }
    }

    /// Get number of connected clients
    pub fn clients(&self) -> usize {
        self.spawned_interfaces.lock().unwrap().len()
    }

    /// Track received announce from spawned interface
    pub fn received_announce(&mut self, from_spawned: bool) {
        if from_spawned {
            self.base.received_announce(false);
        }
    }

    /// Track sent announce from spawned interface
    pub fn sent_announce(&mut self, from_spawned: bool) {
        if from_spawned {
            self.base.sent_announce(false);
        }
    }

    /// Process outgoing (no-op for server)
    pub fn process_outgoing(&self, _data: Vec<u8>) {
        // Server doesn't send directly
    }

    /// Detach server
    pub fn detach(&mut self) {
        self.base.online = false;
        // Listener will be dropped when Arc count reaches 0
    }

    /// Get string representation
    pub fn to_string(&self) -> String {
        let ip_str = if self.bind_ip.contains(':') {
            format!("[{}]", self.bind_ip)
        } else {
            self.bind_ip.clone()
        };
        
        format!(
            "TCPServerInterface[{}/{}:{}]",
            self.base.name.as_ref().unwrap_or(&"unnamed".to_string()),
            ip_str,
            self.bind_port
        )
    }
}

impl std::fmt::Display for TcpClientInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

impl std::fmt::Display for TcpServerInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

#[cfg(test)]
mod tests {
    /// The platform's "the network is back" nudge is never lost. A loop
    /// takes the nudge count before each attempt, so a nudge that lands
    /// mid-attempt (not waiting) cuts the next wait short, and one that
    /// lands during a wait ends it. Until 2026-09-25 the nudge was a bare
    /// notify: one that came mid-attempt was lost and the loop slept its full
    /// backoff (on 2026-09-25 an Android phone got its network back at 01:36
    /// and reconnected at 01:41). One test, run in order: the count is global.
    #[test]
    fn a_reconnect_nudge_is_never_lost() {
        use std::sync::mpsc;
        use std::time::Duration;
        let wait_in_thread = |seen: u64| {
            let (done_tx, done_rx) = mpsc::channel();
            std::thread::spawn(move || {
                super::wait_or_nudge(300, seen);
                let _ = done_tx.send(());
            });
            done_rx
        };

        // Mid-attempt: the loop took the count, then the network came back.
        let seen = super::nudge_generation();
        super::nudge_reconnect();
        assert!(
            wait_in_thread(seen).recv_timeout(Duration::from_secs(5)).is_ok(),
            "a nudge during the attempt must cut the next 300 s wait short"
        );

        // Waiting: the nudge ends the wait.
        let seen = super::nudge_generation();
        let done = wait_in_thread(seen);
        super::nudge_reconnect();
        assert!(done.recv_timeout(Duration::from_secs(5)).is_ok(), "a nudge ends a wait");
    }

    /// A peer that accepts and immediately resets us must not be dialled
    /// every 5 s forever: each short-lived connection advances the backoff.
    #[test]
    fn short_lived_connections_keep_the_reconnect_backoff_climbing() {
        use super::TcpClientInterface as T;
        assert_eq!(T::reconnect_wait_secs(0), 5);
        assert_eq!(T::reconnect_wait_secs(3), 40);
        assert_eq!(T::reconnect_wait_secs(6), 300);
        assert_eq!(T::reconnect_wait_secs(40), 300, "capped");
        let first = |lasted| (0..9).map(|n| T::reconnect_delay_secs(n, lasted)).collect::<Vec<_>>();
        assert_eq!(first(false), [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(first(true), [0, 5, 10, 20, 40, 80, 160, 300, 300], "one attempt at once, then the same waits");
        let mut streak = 0;
        for _ in 0..7 {
            streak = T::next_short_lived_streak(streak, 0.2);
        }
        assert_eq!(streak, 7);
        assert_eq!(T::reconnect_wait_secs(streak), 300, "seven immediate resets → five-minute wait");
        assert_eq!(T::next_short_lived_streak(streak, 3600.0), 0, "a connection that lasted resets the streak");
    }

    /// The iPad app, 2026-12-17: it closes a connection on which nothing came
    /// in for 180 s, which is every time its user opens it again after a
    /// longer break, and dialled again 5 s later. Of five messages sent in the
    /// first 3 s, two failed. The peer had done nothing against us, so the
    /// first attempt has no reason to wait.
    #[test]
    fn a_connection_that_lasted_is_replaced_at_once() {
        let (iface, server) = make_connected_pair();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        {
            let mut iface = iface.lock().unwrap();
            iface.target_ip = "127.0.0.1".to_string();
            iface.target_port = listener.local_addr().unwrap().port();
        }
        let dialled_within = |within: Duration| {
            let deadline = Instant::now() + within;
            loop {
                match listener.accept() {
                    Ok((stream, _)) => return Some(stream),
                    Err(_) if Instant::now() >= deadline => return None,
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        };
        // Whoever hears that it is lost can tell that it is being made again.
        const NAME: &str = "tcp-replaced-at-once";
        iface.lock().unwrap().base.name = Some(NAME.to_string());
        let (tells, lost) = std::sync::mpsc::channel();
        let tells = Mutex::new(tells);
        Transport::add_interface_down_listener(Arc::new(move |name: &str| {
            if name == NAME {
                let _ = tells.lock().unwrap().send(Transport::is_connecting(NAME));
            }
        }));
        TcpClientInterface::start_read_loop(Arc::clone(&iface));
        thread::sleep(Duration::from_secs_f64(TcpClientInterface::SHORT_LIVED_CONNECTION_SECS + 0.5));
        // Only now: other tests put their own interfaces in place of all others.
        let stub = crate::transport::InterfaceStubConfig { name: NAME.to_string(), online: Some(true), ..Default::default() };
        Transport::register_interface_stub_config(stub);
        drop(server);
        let second = dialled_within(Duration::from_secs(3));
        assert!(second.is_some(), "the next connection waited although the last one had lasted");
        assert_eq!(lost.recv_timeout(Duration::from_secs(1)), Ok(true));
        thread::sleep(Duration::from_millis(50));
        assert!(!Transport::is_connecting(NAME), "it has connected");

        // This one ends at once, as a peer that turns us away ends it.
        drop(second);
        assert!(dialled_within(Duration::from_secs(3)).is_none(), "a peer that turned us away was dialled again at once");
        iface.lock().unwrap().detached = true;
    }

    /// Whether something comes true within 3 s.
    fn within(done: &dyn Fn() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !done() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// The Pixel, 2026-12-21, on a Wi-Fi that came and went: the attempt as the
    /// network came back failed ("No route to host"), and the next one waited
    /// for more than a minute. The attempts without a network had counted, and
    /// so had each connection that the last break had cut off within 10 s.
    #[test]
    fn the_waits_begin_again_when_the_network_is_back() {
        const NAME: &str = "tcp-network-back";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = [("name", NAME), ("target_host", "127.0.0.1"), ("target_port", &address.port().to_string())]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into();
        let iface = Arc::new(Mutex::new(TcpClientInterface::new(&config).unwrap()));
        TcpClientInterface::start_read_loop(Arc::clone(&iface));
        let network_is_back = || {
            assert!(within(&|| super::WAITING_TO_RECONNECT.lock().unwrap().contains(NAME)), "it waits for its next attempt");
            super::nudge_reconnect();
            assert!(within(&|| !Transport::is_connecting(NAME)), "that attempt is over");
        };
        for _ in 0..3 {
            drop(listener.accept().unwrap()); // cut off at once
            network_is_back();
        }
        drop(listener);
        network_is_back(); // cuts the last one's wait short
        network_is_back();
        let listener = TcpListener::bind(address).unwrap();
        listener.set_nonblocking(true).unwrap();
        thread::sleep(Duration::from_secs(TcpClientInterface::RECONNECT_WAIT_BASE));
        assert!(within(&|| listener.accept().is_ok()), "the next attempt comes 5 s after the failed one");
        iface.lock().unwrap().detached = true;
    }

    /// A connection is being made from the start of its first attempt until
    /// that has connected or failed, and again when the network comes back. In
    /// the waits between the attempts after that it is not.
    #[test]
    fn a_connection_is_being_made_until_it_has_connected_or_failed() {
        const NAME: &str = "tcp-being-made";
        let nobody = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let config = [("name", NAME), ("target_host", "127.0.0.1"), ("target_port", &nobody.to_string())]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into();
        let iface = Arc::new(Mutex::new(TcpClientInterface::new(&config).unwrap()));
        assert!(!Transport::is_connecting(NAME), "the first attempt has failed");

        TcpClientInterface::start_read_loop(Arc::clone(&iface));
        assert!(within(&|| super::WAITING_TO_RECONNECT.lock().unwrap().contains(NAME)), "it waits for its next attempt");
        assert!(!Transport::is_connecting(NAME));
        let attempt = iface.lock().unwrap();
        super::nudge_reconnect();
        assert!(Transport::is_connecting(NAME), "the network is back");
        drop(attempt);
        assert!(within(&|| !Transport::is_connecting(NAME)), "that attempt has failed as well");
        iface.lock().unwrap().detached = true;
    }

    /// Whoever waits for the connections goes on as soon as the last of them has
    /// connected or failed.
    #[test]
    fn the_wait_for_the_connections_ends_with_the_last_of_them() {
        const NAMES: [&str; 2] = ["tcp-first", "tcp-last"];
        NAMES.into_iter().for_each(Transport::connection_begins);
        let (tells, over) = std::sync::mpsc::channel();
        thread::spawn(move || {
            Transport::wait_until_initialized();
            let _ = tells.send(());
        });
        Transport::connection_ends(NAMES[0]);
        assert!(over.recv_timeout(Duration::from_millis(100)).is_err(), "one of them is still being made");
        Transport::connection_ends(NAMES[1]);
        // Other tests make connections meanwhile, none for longer than 5 s.
        assert!(over.recv_timeout(Duration::from_secs(8)).is_ok());
    }

    use super::*;

    // RNS/Interfaces/TCPInterface.py:337-340 `check_frame_len`.
    // Before this gate the read loops used a `HEADER_MINSIZE = 2`
    // placeholder and had no upper bound at all.
    #[test]
    fn frame_len_bounds_match_the_reference() {
        let hw_mtu = 1024usize;
        let ifac_size = 16usize;
        let min = crate::reticulum::HEADER_MINSIZE;

        assert!(!TcpClientInterface::check_frame_len(0, hw_mtu, ifac_size));
        assert!(
            !TcpClientInterface::check_frame_len(min, hw_mtu, ifac_size),
            "HEADER_MINSIZE itself is rejected — the reference bound is `<=`"
        );
        assert!(
            !TcpClientInterface::check_frame_len(3, hw_mtu, ifac_size),
            "a 3-byte stub frame must be dropped; it only passed under the HEADER_MINSIZE=2 placeholder"
        );
        assert!(TcpClientInterface::check_frame_len(min + 1, hw_mtu, ifac_size));
        assert!(
            TcpClientInterface::check_frame_len(hw_mtu + ifac_size, hw_mtu, ifac_size),
            "exactly HW_MTU + ifac_size is still accepted — the reference bound is `>`"
        );
        assert!(
            !TcpClientInterface::check_frame_len(hw_mtu + ifac_size + 1, hw_mtu, ifac_size),
            "one byte over HW_MTU + ifac_size must be dropped; there was no upper bound at all before"
        );
    }

    // RNS/Interfaces/TCPInterface.py:408 — the accumulating frame buffer is
    // reset once it passes HW_MTU*2 without a closing flag.
    #[test]
    fn frame_buffer_is_reset_past_twice_hw_mtu() {
        let hw_mtu = 1024usize;
        assert!(!TcpClientInterface::frame_buffer_exceeded(hw_mtu * 2, hw_mtu));
        assert!(TcpClientInterface::frame_buffer_exceeded(hw_mtu * 2 + 1, hw_mtu));
    }

    #[test]
    fn test_hdlc_escape() {
        let data = vec![0x12, Hdlc::FLAG, 0x34, Hdlc::ESC, 0x56];
        let escaped = Hdlc::escape(&data);
        assert!(escaped.len() > data.len());
        assert!(!escaped.contains(&Hdlc::FLAG));
    }

    #[test]
    fn test_kiss_escape() {
        let data = vec![0x12, Kiss::FEND, 0x34, Kiss::FESC, 0x56];
        let escaped = Kiss::escape(&data);
        assert!(escaped.len() > data.len());
        assert!(!escaped.contains(&Kiss::FEND));
        assert_eq!(escaped.iter().filter(|&&b| b == Kiss::FESC).count(), 2);
    }

    // ── Helpers for integration tests ─────────────────────────────────

    /// Create a TcpClientInterface connected to a local listener, returning
    /// (Arc<Mutex<interface>>, server_stream).
    fn make_connected_pair() -> (Arc<Mutex<TcpClientInterface>>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Connect a raw stream first, then inject it via from_socket
        let client_stream = TcpStream::connect_timeout(
            &addr,
            Duration::from_secs(2),
        ).unwrap();
        client_stream.set_nodelay(true).unwrap();

        let (server_stream, _) = listener.accept().unwrap();
        server_stream.set_nodelay(true).unwrap();

        let mut iface = TcpClientInterface::from_socket(
            "test".to_string(),
            client_stream,
        );
        // Mark as initiator so the read-loop will attempt reconnect
        iface.initiator = true;

        (Arc::new(Mutex::new(iface)), server_stream)
    }

    /// What start_heartbeat_loop writes is two flags. A frame reader skips an
    /// empty frame. RNS 1.6 counts anything shorter than a packet as a
    /// protocol violation.
    #[test]
    fn the_heartbeat_is_an_empty_frame() {
        let (iface, mut server) = make_connected_pair();
        iface.lock().unwrap().process_outgoing(Vec::new()).unwrap();
        iface.lock().unwrap().process_outgoing(vec![1, Hdlc::FLAG]).unwrap();
        let mut got = [0u8; 7];
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        server.read_exact(&mut got).unwrap();
        assert_eq!(got, [Hdlc::FLAG, Hdlc::FLAG, Hdlc::FLAG, 1, Hdlc::ESC, Hdlc::FLAG ^ Hdlc::ESC_MASK, Hdlc::FLAG]);
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 1: Clone fd remains valid while original fd lives
    //
    // Reproduces the basic setup from retichat.log:
    //   TCP socket clone: original_fd=7 clone_fd=8
    // Verifies the clone can read while the original is used for writes.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    fn test_clone_fd_survives_concurrent_writes() {
        let (iface_arc, mut server) = make_connected_pair();

        // Clone the socket exactly like start_read_loop does
        let clone = {
            let iface = iface_arc.lock().unwrap();
            iface.socket.as_ref().unwrap().try_clone().unwrap()
        };

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let orig_fd = iface_arc.lock().unwrap().socket.as_ref().unwrap().as_raw_fd();
            let clone_fd = clone.as_raw_fd();
            eprintln!("test: original_fd={} clone_fd={}", orig_fd, clone_fd);
            assert_ne!(orig_fd, clone_fd, "clone must have a distinct fd");
        }

        clone.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        // Start a reader thread (simulates start_read_loop's inner 'reading loop)
        let reader = {
            let mut read_sock = clone;
            thread::spawn(move || -> Vec<u8> {
                let mut buf = [0u8; 4096];
                let mut received = Vec::new();
                loop {
                    match read_sock.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => break,
                        Err(e) => panic!("read error (EBADF?): {}", e),
                    }
                }
                received
            })
        };

        // Simulate concurrent outgoing writes on the *original* socket
        // (like synthesize_tunnel + PSYNC path requests from Transport threads)
        for i in 0..20 {
            {
                let mut iface = iface_arc.lock().unwrap();
                let payload = format!("write_{:04}", i);
                let _ = iface.process_outgoing(payload.into_bytes());
            }
            thread::sleep(Duration::from_millis(50));
        }

        // Server sends data through — the clone must receive it
        let test_payload = b"server_data_hello";
        server.write_all(test_payload).unwrap();
        server.flush().unwrap();

        // Wait for reader to finish (read timeout)
        let received = reader.join().expect("reader thread panicked");
        // The received data includes HDLC frames from process_outgoing that the
        // _server_ sees, but the server also sent test_payload.  Check the reader
        // got the server's payload.
        assert!(
            received.windows(test_payload.len()).any(|w| w == test_payload),
            "clone failed to receive server data — possible EBADF or fd invalidation\nreceived {} bytes: {:?}",
            received.len(),
            String::from_utf8_lossy(&received),
        );
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 2: Dropping original socket does NOT invalidate the clone
    //
    // Simulates what happens when process_outgoing gets a write error and
    // sets self.socket = None (dropping the TcpStream, calling close(fd)).
    // The clone — which has its own fd via dup() — must keep working.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    fn test_clone_survives_original_drop() {
        let (iface_arc, mut server) = make_connected_pair();

        // Clone exactly like start_read_loop
        let mut clone = {
            let iface = iface_arc.lock().unwrap();
            iface.socket.as_ref().unwrap().try_clone().unwrap()
        };

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let orig_fd = iface_arc.lock().unwrap().socket.as_ref().unwrap().as_raw_fd();
            let clone_fd = clone.as_raw_fd();
            eprintln!("test: original_fd={} clone_fd={}", orig_fd, clone_fd);
        }

        // Drop the original (simulates write-error path: self.socket = None)
        {
            let mut iface = iface_arc.lock().unwrap();
            iface.socket = None;
            iface.base.online = false;
        }

        // The clone must still work.  Server sends data, clone reads it.
        let test_payload = b"after_drop_test";
        server.write_all(test_payload).unwrap();
        server.flush().unwrap();

        clone.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 256];
        let n = clone.read(&mut buf).expect("clone read failed after original drop — EBADF?");
        assert_eq!(&buf[..n], test_payload, "clone received wrong data after original drop");
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 3: Reconnect creates new socket — old clone must be independent
    //
    // Simulates the full retichat.log cycle:
    //   1. Connect → clone for read loop
    //   2. Connection dies → drop original
    //   3. Reconnect with new socket
    //   4. Old clone fd must not collide with new socket fd
    //
    // From the log:
    //   First:  original_fd=7 clone_fd=8
    //   After:  original_fd=7 clone_fd=10  (fd=8 reused by something else)
    // ────────────────────────────────────────────────────────────────────
    #[test]
    #[cfg(unix)]
    fn test_reconnect_fd_independence() {
        use std::os::unix::io::AsRawFd;

        // Set up server that accepts two connections (original + reconnect)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_thread = thread::spawn(move || {
            let (s1, _) = listener.accept().unwrap();
            let (s2, _) = listener.accept().unwrap();
            (s1, s2)
        });

        // --- Connection 1 ---
        let stream1 = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream1.set_nodelay(true).unwrap();
        let mut clone1 = stream1.try_clone().unwrap();

        let orig_fd1 = stream1.as_raw_fd();
        let clone_fd1 = clone1.as_raw_fd();
        eprintln!("connection1: original_fd={} clone_fd={}", orig_fd1, clone_fd1);

        // Simulate connection death — drop original + close its fd
        drop(stream1);

        // Open some decoy fds to simulate the OS reusing the number
        // (like iOS allocating fds for ViewBridge, etc.)
        let decoy1 = std::fs::File::open("/dev/null").ok();
        let decoy2 = std::fs::File::open("/dev/null").ok();
        let decoy_fds: Vec<i32> = [&decoy1, &decoy2]
            .iter()
            .filter_map(|d| d.as_ref().map(|f| f.as_raw_fd()))
            .collect();
        eprintln!("decoy fds: {:?}", decoy_fds);

        // --- Connection 2 (reconnect) ---
        let stream2 = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream2.set_nodelay(true).unwrap();
        let mut clone2 = stream2.try_clone().unwrap();

        let orig_fd2 = stream2.as_raw_fd();
        let clone_fd2 = clone2.as_raw_fd();
        eprintln!("connection2: original_fd={} clone_fd={}", orig_fd2, clone_fd2);

        // Key assertion: clone1's fd must not be the same as any new fd
        assert_ne!(clone_fd1, orig_fd2, "clone1 fd reused as reconnect original — fd collision!");
        assert_ne!(clone_fd1, clone_fd2, "clone1 fd reused as reconnect clone — fd collision!");

        // clone1 should be EBADF or disconnected at this point (server-side close)
        clone1.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 16];
        let result = clone1.read(&mut buf);
        eprintln!("clone1 read after reconnect: {:?}", result);
        // Either Ok(0) (connection closed) or error — NOT a successful read
        match result {
            Ok(0) => {} // expected: server side closed
            Ok(n) => panic!("clone1 read {} bytes from a dead connection — fd collision!", n),
            Err(_) => {} // expected: broken pipe / connection reset / EBADF
        }

        // clone2 must work on the new connection
        let (_server1, mut server2) = server_thread.join().unwrap();
        let test_data = b"reconnect_works";
        server2.write_all(test_data).unwrap();
        server2.flush().unwrap();

        clone2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = clone2.read(&mut buf).expect("clone2 read failed on new connection");
        assert_eq!(&buf[..n], test_data);

        drop(decoy1);
        drop(decoy2);
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 4: Stress-test concurrent read/write with fd validity checks
    //
    // Exercises the exact concurrency pattern from retichat.log:
    //   - Reader thread blocked on socket.read()
    //   - Multiple writer threads calling process_outgoing()
    //   - Timed check that the reader fd stays valid for 5 seconds
    //
    // This is the pattern that triggers EBADF on macOS Catalyst.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    #[cfg(unix)]
    fn test_concurrent_rw_fd_stability() {
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (iface_arc, mut server) = make_connected_pair();

        let clone = {
            let iface = iface_arc.lock().unwrap();
            iface.socket.as_ref().unwrap().try_clone().unwrap()
        };
        let clone_fd = clone.as_raw_fd();
        eprintln!("test: clone_fd={}", clone_fd);

        let stop = Arc::new(AtomicBool::new(false));
        let ebadf_detected = Arc::new(AtomicBool::new(false));

        // Reader thread — mirrors start_read_loop's 'reading loop
        let reader = {
            let stop_r = Arc::clone(&stop);
            let ebadf_r = Arc::clone(&ebadf_detected);
            let mut read_sock = clone;
            read_sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_r.load(Ordering::Relaxed) {
                    match read_sock.read(&mut buf) {
                        Ok(_) => {}
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => continue,
                        Err(ref e) if e.raw_os_error() == Some(9) => {
                            eprintln!("EBADF detected on clone_fd={}", read_sock.as_raw_fd());
                            ebadf_r.store(true, Ordering::Relaxed);
                            return;
                        }
                        Err(e) => {
                            eprintln!("reader error: {}", e);
                            return;
                        }
                    }
                }
            })
        };

        // Writer threads — simulate Transport threads sending packets
        // (synthesize_tunnel, PSYNC path requests, link requests, keepalives)
        let writers: Vec<_> = (0..4).map(|tid| {
            let iface = Arc::clone(&iface_arc);
            let stop_w = Arc::clone(&stop);
            thread::spawn(move || {
                let mut i = 0u32;
                while !stop_w.load(Ordering::Relaxed) {
                    {
                        let mut guard = iface.lock().unwrap();
                        let payload = format!("t{}_{}", tid, i);
                        let _ = guard.process_outgoing(payload.into_bytes());
                    }
                    i += 1;
                    thread::sleep(Duration::from_millis(10));
                }
            })
        }).collect();

        // Server sends periodic data (like inbound announces/proofs)
        let server_writer = {
            let stop_s = Arc::clone(&stop);
            thread::spawn(move || {
                let mut i = 0u32;
                while !stop_s.load(Ordering::Relaxed) {
                    let data = format!("srv_{}", i);
                    if server.write_all(data.as_bytes()).is_err() {
                        break;
                    }
                    let _ = server.flush();
                    i += 1;
                    thread::sleep(Duration::from_millis(50));
                }
            })
        };

        // Run for 5 seconds then check
        thread::sleep(Duration::from_secs(5));
        stop.store(true, Ordering::Relaxed);

        reader.join().unwrap();
        for w in writers { w.join().unwrap(); }
        server_writer.join().unwrap();

        // Verify the clone fd was valid (fcntl F_GETFD) for the entire duration
        assert!(
            !ebadf_detected.load(Ordering::Relaxed),
            "EBADF detected on clone_fd={} during concurrent read/write — \
             fd was invalidated while in use",
            clone_fd,
        );
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 5: ManuallyDrop EBADF guard prevents double-close
    //
    // Simulates something else in the process closing our fd, after which
    // Rust's Drop would close() the same fd number — now belonging to a
    // different socket.  Verifies that ManuallyDrop prevents this.  (The OS
    // never closes our fd behind our back: a socket it makes defunct keeps
    // its fd — see Test 9.)
    // ────────────────────────────────────────────────────────────────────
    #[test]
    #[cfg(unix)]
    fn test_manually_drop_prevents_double_close_on_ebadf() {
        use std::os::unix::io::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            s
        });

        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let clone = stream.try_clone().unwrap();
        let clone_fd = clone.as_raw_fd();
        let _server_stream = server.join().unwrap();

        // Simulate something else closing our fd.
        unsafe { libc::close(clone_fd); }

        // Now wrap in ManuallyDrop (as our real code does)
        let manual = std::mem::ManuallyDrop::new(clone);

        // Open a new socket — it will likely reuse clone_fd
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = thread::spawn(move || {
            let (s, _) = listener2.accept().unwrap();
            s
        });
        let mut innocent = TcpStream::connect_timeout(&addr2, Duration::from_secs(2)).unwrap();
        let innocent_fd = innocent.as_raw_fd();
        let _server2_stream = server2.join().unwrap();

        eprintln!("clone_fd={} innocent_fd={}", clone_fd, innocent_fd);

        // Without ManuallyDrop, dropping `clone` here would call
        // close(clone_fd), which — if reused — would kill the innocent
        // socket.  With ManuallyDrop, the fd is NOT closed.
        //
        // ManuallyDrop goes out of scope here without calling close().
        // (std::mem::drop on a ManuallyDrop is intentionally a no-op)
        std::mem::forget(manual);

        // The innocent socket must still be alive
        innocent.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 16];
        let result = innocent.read(&mut buf);
        // Should get WouldBlock/TimedOut, NOT EBADF
        match result {
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut => {
                // Good — socket is still alive
            }
            Err(ref e) if e.raw_os_error() == Some(9) => {
                panic!(
                    "innocent socket (fd={}) got EBADF — ManuallyDrop failed to \
                     prevent double-close of reused fd={}",
                    innocent_fd, clone_fd,
                );
            }
            Ok(0) => {} // Server closed — still means the fd was valid
            Ok(_) => {} // Got data — fine
            Err(e) => {
                // Connection reset etc. — fd was at least valid
                eprintln!("innocent read error (not EBADF, OK): {}", e);
            }
        }
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 6: Full retichat.log scenario end-to-end
    //
    // Replays the exact sequence from the attached log:
    //   18:05:27  TCP connect, clone fd=7→8
    //   18:05:27  synthesize_tunnel (outbound write via process_outgoing)
    //   18:05:30… PSYNC path requests (more outbound writes)
    //   18:06:06  EBADF on fd=8
    //   18:06:11  Reconnect, new clone fd=7→10
    //
    // This closes the clone's fd to get EBADF, which covers something else
    // in the process closing it (the OS does not: see Test 9), and verifies
    // that ManuallyDrop prevents cascade corruption and reconnect produces
    // a working new connection.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    #[cfg(unix)]
    fn test_full_ebadf_reconnect_scenario() {
        use std::os::unix::io::AsRawFd;

        // --- Phase 1: "RPi" server that accepts two connections ---
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_thread = thread::spawn(move || {
            let (s1, _) = listener.accept().unwrap();
            s1.set_nodelay(true).unwrap();
            // Simulate RPi: keep the connection alive, accept a second one later
            let (s2, _) = listener.accept().unwrap();
            s2.set_nodelay(true).unwrap();
            (s1, s2)
        });

        // --- Phase 2: Connect like retichat.log 18:05:27 ---
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream.set_nodelay(true).unwrap();
        let mut iface = TcpClientInterface::from_socket("RPi".to_string(), stream);
        iface.initiator = true;

        // Clone for read loop
        let clone = iface.socket.as_ref().unwrap().try_clone().unwrap();
        let orig_fd = iface.socket.as_ref().unwrap().as_raw_fd();
        let clone_fd = clone.as_raw_fd();
        eprintln!("phase2: original_fd={} clone_fd={}", orig_fd, clone_fd);

        // Wrap clone in ManuallyDrop like start_read_loop does
        let clone = std::mem::ManuallyDrop::new(clone);

        // --- Phase 3: Outgoing writes (synthesize_tunnel + PSYNC) ---
        for i in 0..5 {
            let payload = format!("tunnel_synth_{}", i);
            assert!(iface.process_outgoing(payload.into_bytes()).is_ok(), "write {} failed", i);
        }

        // --- Phase 4: Simulate EBADF (something else closes clone's fd) ---
        unsafe { libc::close(clone_fd); }

        // Verify clone is now EBADF
        let mut buf = [0u8; 16];
        // Deref through ManuallyDrop to get &TcpStream
        let read_result = (&*clone).set_read_timeout(Some(Duration::from_millis(100)));
        eprintln!("phase4: set_read_timeout after close: {:?}", read_result);

        // The read loop would detect EBADF here and set ebadf=true
        // ManuallyDrop ensures we don't call close() on the now-reused fd
        let _ = buf;

        // --- Phase 5: Simulate something else grabbing the old fd ---
        // Open a file to reuse clone_fd's number (like iOS ViewBridge)
        let decoy = std::fs::File::open("/dev/null").ok();
        if let Some(ref f) = decoy {
            eprintln!("phase5: decoy reused fd={}", f.as_raw_fd());
        }

        // Drop the ManuallyDrop — this MUST NOT call close()
        // (if it did, it would close the decoy file)
        // ManuallyDrop prevents the inner TcpStream's Drop from running.
        std::mem::forget(clone);

        // Verify decoy is still alive (ManuallyDrop protected it)
        if let Some(ref f) = decoy {
            use std::io::Read;
            let mut dbuf = [0u8; 1];
            let r = f.try_clone().and_then(|mut c| c.read(&mut dbuf));
            // /dev/null reads as Ok(0) — the point is it doesn't return EBADF
            assert!(r.is_ok(), "decoy fd corrupted by ManuallyDrop — double-close! {:?}", r);
        }

        // --- Phase 6: Reconnect (18:06:11 in the log) ---
        // Drop old socket
        iface.socket = None;
        iface.base.online = false;

        // Reconnect to the same server (second accept)
        let stream2 = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream2.set_nodelay(true).unwrap();
        let new_orig_fd = stream2.as_raw_fd();
        let new_clone = stream2.try_clone().unwrap();
        let new_clone_fd = new_clone.as_raw_fd();
        eprintln!("phase6: original_fd={} clone_fd={}", new_orig_fd, new_clone_fd);

        // The new clone must not collide with the old clone's fd
        // (which is now owned by the decoy)
        if let Some(ref f) = decoy {
            assert_ne!(new_clone_fd, f.as_raw_fd(),
                "new clone fd collided with decoy — would cause cross-corruption");
        }

        // Store new socket and verify writes work
        iface.socket = Some(stream2);
        iface.base.online = true;
        assert!(iface.process_outgoing(b"after_reconnect".to_vec()).is_ok());

        // Verify new clone can read from server
        let (_srv1, mut srv2) = server_thread.join().unwrap();
        let test_data = b"reconnect_data";
        srv2.write_all(test_data).unwrap();
        srv2.flush().unwrap();

        let mut read_clone = new_clone;
        read_clone.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut rbuf = [0u8; 256];
        let n = read_clone.read(&mut rbuf).expect("new clone read failed after reconnect");
        // Data includes HDLC-framed outbound writes + the raw test_data from server
        assert!(n > 0, "new clone received no data after reconnect");

        drop(decoy);
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 7: HDLC frame parsing — consecutive frames all delivered
    //
    // Regression test for the drain(..=frame_end) bug:
    //   `drain(..=frame_end)` consumed the end FLAG which is also the
    //   start FLAG of the next frame, so every other frame was silently
    //   dropped.  Fixed to `drain(..frame_end)` (exclusive).
    //
    // Encodes N distinct HDLC frames into a single byte stream (exactly
    // as a remote rnsd would send them), feeds the stream through the
    // same parsing logic used in start_read_loop, and asserts that ALL
    // frames are decoded.  Before the fix, only frames at even indices
    // would survive.
    // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §2
    // ────────────────────────────────────────────────────────────────────
    #[test]
    fn test_hdlc_all_consecutive_frames_decoded() {
        // Build N payloads and HDLC-encode them into one stream
        let payloads: Vec<Vec<u8>> = (0u8..8).map(|i| vec![0xAA, i, 0x55]).collect();

        let mut stream = Vec::new();
        for p in &payloads {
            stream.push(Hdlc::FLAG);
            stream.extend_from_slice(&Hdlc::escape(p));
        }
        // Final FLAG closes the last frame
        stream.push(Hdlc::FLAG);

        // Run the exact parsing logic from start_read_loop
        let mut frame_buffer: Vec<u8> = Vec::new();
        let mut decoded: Vec<Vec<u8>> = Vec::new();

        frame_buffer.extend_from_slice(&stream);

        loop {
            if let Some(frame_start) = frame_buffer.iter().position(|&b| b == Hdlc::FLAG) {
                if let Some(frame_end_offset) = frame_buffer[frame_start + 1..].iter().position(|&b| b == Hdlc::FLAG) {
                    let frame_end = frame_start + 1 + frame_end_offset;
                    let frame = &frame_buffer[frame_start + 1..frame_end];

                    // Unescape
                    let mut unescaped = Vec::new();
                    let mut esc = false;
                    for &byte in frame {
                        if esc {
                            if byte == (Hdlc::FLAG ^ Hdlc::ESC_MASK) {
                                unescaped.push(Hdlc::FLAG);
                            } else if byte == (Hdlc::ESC ^ Hdlc::ESC_MASK) {
                                unescaped.push(Hdlc::ESC);
                            }
                            esc = false;
                        } else if byte == Hdlc::ESC {
                            esc = true;
                        } else {
                            unescaped.push(byte);
                        }
                    }

                    if !unescaped.is_empty() {
                        decoded.push(unescaped);
                    }

                    // The fix: drain(..frame_end) keeps the FLAG at frame_end
                    // as the start of the next frame.
                    frame_buffer.drain(..frame_end);
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        assert_eq!(
            decoded.len(), payloads.len(),
            "decoded {} frames but expected {} — drain(..=frame_end) bug \
             would cause only even-indexed frames to survive (got: {:?})",
            decoded.len(), payloads.len(), decoded,
        );
        for (i, (got, want)) in decoded.iter().zip(payloads.iter()).enumerate() {
            assert_eq!(got, want, "frame {} payload mismatch", i);
        }
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 8: HDLC round-trip — encode then decode recovers exact bytes
    //
    // Verifies the escape/unescape symmetry for all byte values including
    // FLAG (0x7E) and ESC (0x7D), which are the exact bytes that trigger
    // the escaping path.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    fn test_hdlc_roundtrip_all_bytes() {
        // All 256 byte values, plus a payload that contains FLAG and ESC
        let payloads: &[&[u8]] = &[
            &[0x00],
            &[0x7D],                       // ESC alone
            &[0x7E],                       // FLAG alone
            &[0x7D, 0x7E],                 // ESC then FLAG
            &[0x7E, 0x7D],                 // FLAG then ESC
            &[0x7E, 0x7E, 0x7D, 0x7D],    // repeated specials
            b"hello world",
            b"\x00\x01\x02\xFE\xFF",
        ];

        for &payload in payloads {
            let mut stream = Vec::new();
            stream.push(Hdlc::FLAG);
            stream.extend_from_slice(&Hdlc::escape(payload));
            stream.push(Hdlc::FLAG);

            // Parse
            let frame_start = stream.iter().position(|&b| b == Hdlc::FLAG).unwrap();
            let frame_end_offset = stream[frame_start + 1..].iter().position(|&b| b == Hdlc::FLAG).unwrap();
            let frame_end = frame_start + 1 + frame_end_offset;
            let frame = &stream[frame_start + 1..frame_end];

            let mut unescaped = Vec::new();
            let mut esc = false;
            for &byte in frame {
                if esc {
                    if byte == (Hdlc::FLAG ^ Hdlc::ESC_MASK) { unescaped.push(Hdlc::FLAG); }
                    else if byte == (Hdlc::ESC ^ Hdlc::ESC_MASK) { unescaped.push(Hdlc::ESC); }
                    esc = false;
                } else if byte == Hdlc::ESC {
                    esc = true;
                } else {
                    unescaped.push(byte);
                }
            }

            assert_eq!(
                unescaped, payload,
                "HDLC round-trip failed for payload {:?}", payload,
            );
        }
    }

    /// Descriptors of this process whose socket is bound to `local`.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn descriptors_bound_to(local: std::net::SocketAddr) -> Vec<libc::c_int> {
        let max = unsafe { libc::getdtablesize() }.min(65536);
        (0..max)
            .filter(|&fd| {
                let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                let rc = unsafe { libc::getsockname(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len) };
                if rc != 0 || ss.ss_family as libc::c_int != libc::AF_INET {
                    return false;
                }
                let sin = unsafe { &*(&ss as *const _ as *const libc::sockaddr_in) };
                let addr = std::net::SocketAddr::from((
                    std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                ));
                addr == local
            })
            .collect()
    }

    /// Whether `cond` holds within `within`.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn holds_within(cond: impl Fn() -> bool, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while !cond() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
        true
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 9: a read fails EBADF on a descriptor that is still open
    //
    // 2026-10-13 15:40:22, the staging rfed on macOS: while nesessionmanager
    // reinstalled the Local Network policy, NECP marked the backbone socket
    // defunct. The writer's send() failed EPIPE and the read loop's read()
    // on its clone failed EBADF, and the loop leaked the clone as "reclaimed
    // by OS". Nothing had reclaimed it: lsof showed the dead socket still
    // open on rfed's fd 4 hours later. Apple's kernel does not close a
    // process's descriptors; a read on a socket it has made unusable fails
    // EBADF and the descriptor stays ours to close.
    //
    // Only the OS can make a socket defunct, so this drains it instead:
    // once a descriptor of a socket is closed under a thread blocked in a
    // call on it, XNU fails every read that waits on that socket with
    // EBADF, through any of its descriptors, and leaves the others open.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn read_loop_closes_its_clone_when_a_read_fails_ebadf_on_an_open_descriptor() {
        use std::os::unix::io::IntoRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(2)).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let local = client.local_addr().unwrap();
        // Our own descriptor of the socket, to dup the doomed ones from.
        let spare = client.try_clone().unwrap();
        // An accepted connection's interface: no reconnect, so the loop ends
        // once its read fails.
        let iface_arc = Arc::new(Mutex::new(TcpClientInterface::from_socket(
            "ebadf-on-an-open-descriptor".to_string(),
            client,
        )));
        TcpClientInterface::start_read_loop(Arc::clone(&iface_arc));
        // The interface's socket, the spare and the read loop's clone.
        assert!(
            holds_within(|| descriptors_bound_to(local).len() == 3, Duration::from_secs(10)),
            "the read loop never cloned its socket",
        );

        // Close a descriptor of the socket under a thread blocked in recv()
        // on it. The thread may not have reached recv() when its descriptor
        // is closed, and then nothing is drained: try again until the read
        // loop ends. (No read timeout here: SO_RCVTIMEO belongs to the
        // socket, and a short one ends the blocked recv() before the close.)
        let mut ended = false;
        for _ in 0..5 {
            let doomed = spare.try_clone().unwrap().into_raw_fd();
            let blocked = thread::spawn(move || {
                let mut b = [0u8; 1];
                unsafe { libc::recv(doomed, b.as_mut_ptr() as *mut libc::c_void, 1, 0) }
            });
            thread::sleep(Duration::from_millis(200));
            unsafe { libc::close(doomed); }
            blocked.join().unwrap();
            if holds_within(|| !iface_arc.lock().unwrap().reconnecting, Duration::from_secs(3)) {
                ended = true;
                break;
            }
        }
        assert!(ended, "the read loop never failed EBADF: the socket was not drained");
        drop(spare);

        let left = descriptors_bound_to(local);
        assert!(
            left.is_empty(),
            "the read loop left fd {:?} open on its dead connection {} after EBADF",
            left, local,
        );
    }

    // ────────────────────────────────────────────────────────────────────
    // Test 10: a clone whose fd something else closed is not ours to close
    //
    // The other half of Test 9. When a read fails EBADF because something
    // else in the process closed the clone's fd, that number may already
    // belong to another file, and the read loop must leave it alone.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    #[cfg(unix)]
    fn a_clone_whose_fd_something_else_closed_is_not_ours() {
        use std::os::unix::io::AsRawFd;

        let (iface_arc, _server) = make_connected_pair();
        let clone = iface_arc.lock().unwrap().socket.as_ref().unwrap().try_clone().unwrap();
        let local = clone.local_addr().ok();
        assert!(TcpClientInterface::clone_still_ours(&clone, local));

        let clone = std::mem::ManuallyDrop::new(clone);
        unsafe { libc::close(clone.as_raw_fd()); }
        // The next file opened may take the number.
        let _decoy = std::fs::File::open("/dev/null").unwrap();
        assert!(
            !TcpClientInterface::clone_still_ours(&clone, local),
            "a closed fd, or another file's, was taken for the clone",
        );
    }
}

impl TcpServerInterface {
    /// How long a server interface keeps trying to bind a port that is still
    /// held. `service rnsd restart` starts the new instance while the old one
    /// is still shutting down (persisting its tables after SIGTERM); on
    /// 2026-09-23 the gateway's LAN listener lost that race ("Address already
    /// in use"), rnsd carried on without it, and every LAN peer sat in
    /// reconnect backoff until the next restart.
    pub const BIND_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

    /// Bind `addr`, retrying every half second for `budget` while the port is
    /// still in use. Any other error is returned at once.
    pub fn bind_with_retry(addr: &str, budget: std::time::Duration) -> std::io::Result<std::net::TcpListener> {
        let started = std::time::Instant::now();
        let mut warned = false;
        loop {
            match std::net::TcpListener::bind(addr) {
                Ok(listener) => return Ok(listener),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && started.elapsed() < budget => {
                    if !warned {
                        crate::log(
                            &format!("TCP server: {} is still in use (previous instance shutting down?) — retrying for up to {}s", addr, budget.as_secs()),
                            crate::LOG_WARNING, false, false,
                        );
                        warned = true;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod bind_retry_tests {
    use super::TcpServerInterface;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    #[test]
    fn bind_waits_for_a_port_the_previous_instance_still_holds() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap().to_string();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1200));
            drop(holder);
        });
        let t0 = Instant::now();
        let bound = TcpServerInterface::bind_with_retry(&addr, Duration::from_secs(10))
            .expect("binds once the holder releases the port");
        assert!(t0.elapsed() >= Duration::from_millis(1000), "must have waited for the release");
        assert_eq!(bound.local_addr().unwrap().to_string(), addr);
        release.join().unwrap();
    }

    #[test]
    fn bind_gives_up_after_the_budget() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = holder.local_addr().unwrap().to_string();
        let err = TcpServerInterface::bind_with_retry(&addr, Duration::from_millis(700))
            .expect_err("port never freed");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        drop(holder);
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android", target_os = "macos")))]
mod keepalive_readback_tests {
    use super::{Readback, TcpClientInterface};
    use std::net::{TcpListener, TcpStream};

    /// macOS reads an enabled SO_KEEPALIVE back as its own bit, 0x8, where
    /// Linux reads 1. Until 2026-10-13 the readback was compared exactly, so
    /// every macOS connect warned "SO_KEEPALIVE requested=1 actual=8 — kernel
    /// did not honor request" and never logged `[KEEPALIVE] active`.
    #[test]
    fn a_flag_read_back_as_its_own_bit_is_honoured() {
        assert!(Readback::Flag.honoured(1, 8), "macOS reads an enabled SO_KEEPALIVE back as 0x8");
        assert!(Readback::Flag.honoured(1, 1), "Linux reads it back as 1");
        assert!(!Readback::Flag.honoured(1, 0), "keepalive left off must still warn");
    }

    #[test]
    fn a_number_read_back_changed_is_not_honoured() {
        assert!(Readback::Exact.honoured(5, 5));
        assert!(!Readback::Exact.honoured(5, 8), "a kernel that changed the value must still warn");
    }

    /// Every option `apply_keepalive` sets on a real socket reads back as
    /// honoured on this platform, for plain TCP and for I2P tunnels, so the
    /// `[KEEPALIVE] active` line is logged. This also checks which options
    /// the tables mark as on/off.
    #[test]
    fn keepalive_is_honoured_on_a_real_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        for i2p_tunneled in [false, true] {
            assert!(
                TcpClientInterface::apply_keepalive(&stream, i2p_tunneled),
                "an option read back as not honoured (i2p_tunneled={}): see the warning logged above",
                i2p_tunneled
            );
        }
    }
}

#[cfg(test)]
mod accepted_teardown_tests {
    use super::{TcpClientInterface, TcpServerInterface};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    // ────────────────────────────────────────────────────────────────────
    // A connection a TCPServerInterface accepted is torn down when it closes
    //
    // 2026-11-10, the gateway rnsd after 12 days: 841 threads, 815 of them
    // heartbeat loops of client connections long closed, and 857 MB. The
    // read loop deregistered a closed connection from Transport but left it
    // in the server's list of clients and never marked it detached, the
    // heartbeat's only exit. RNS's teardown() removes it from
    // parent_interface.spawned_interfaces.
    // ────────────────────────────────────────────────────────────────────
    #[test]
    fn a_closed_accepted_connection_leaves_the_server_and_stops_its_heartbeat() {
        fn within(cond: impl Fn() -> bool, limit: Duration) -> bool {
            let deadline = Instant::now() + limit;
            while !cond() {
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(20));
            }
            true
        }

        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut config = std::collections::HashMap::new();
        config.insert("name".to_string(), "teardown-test".to_string());
        config.insert("listen_ip".to_string(), "127.0.0.1".to_string());
        config.insert("listen_port".to_string(), port.to_string());
        let server = TcpServerInterface::new(&config).unwrap();

        let peers: Vec<TcpStream> = (0..3)
            .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
            .collect();
        assert!(within(|| server.clients() == 3, Duration::from_secs(5)),
            "the server never listed the 3 connections ({})", server.clients());
        let accepted: Vec<Arc<Mutex<TcpClientInterface>>> =
            server.spawned_interfaces.lock().unwrap().clone();
        for client in &accepted {
            let iface = client.lock().unwrap();
            assert!(!iface.detached);
            assert!(iface.heartbeat_running, "accepted connections run a heartbeat");
        }

        drop(peers);

        assert!(within(|| server.clients() == 0, Duration::from_secs(5)),
            "closed connections stayed in the server's list ({})", server.clients());
        for client in &accepted {
            assert!(client.lock().unwrap().detached,
                "a closed connection was not detached, so its heartbeat thread never exits");
        }
    }
}
