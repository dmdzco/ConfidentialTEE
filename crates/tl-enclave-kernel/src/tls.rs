//! PID 1's connections to the outside, and the only ones the VM has. HTTPS goes to Google alone, in
//! TLS 1.3, checked against the roots compiled in here. No name is ever looked up: Google's names all
//! answer at the four fixed addresses of Private Google Access, and everything else is an IPv4
//! address to begin with. The name that a certificate must have is still the real one.
//!
//! TLS keeps the VM's own Google tokens from being read on the way. No secret of a job rests on it:
//! what passes here is encrypted, signed or hashed end to end, and checked again by the kernel.
#![forbid(unsafe_code)]

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, NoKeyLog, RootCertStore, StreamOwned,
};
use rustls_pki_types::{CertificateDer, ServerName};

use crate::ensure;

/// `private.googleapis.com`, 199.36.153.8/30: the only addresses that the VPC's firewall lets a
/// worker reach, and the ones where both Cloud Storage and Cloud Run answer.
pub const PGA_IPS: [Ipv4Addr; 4] = [
    Ipv4Addr::new(199, 36, 153, 8),
    Ipv4Addr::new(199, 36, 153, 9),
    Ipv4Addr::new(199, 36, 153, 10),
    Ipv4Addr::new(199, 36, 153, 11),
];
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
pub const STORAGE_HOST: &str = "storage.googleapis.com";
const RUN_DOMAIN: &str = ".run.app";
pub const METADATA_ADDR: SocketAddrV4 =
    SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), HTTP_PORT);

/// Google Trust Services R1 to R4, each signed by itself. GlobalSign's root, which has cross-signed R1
/// for old clients, is not here: whoever holds it could sign for Google's names.
const GOOGLE_ROOTS: [&[u8]; 4] = [
    include_bytes!("roots/gtsr1.der"),
    include_bytes!("roots/gtsr2.der"),
    include_bytes!("roots/gtsr3.der"),
    include_bytes!("roots/gtsr4.der"),
];

/// `ring`, which is in the TCB already. rustls marks it as deprecated because it has no post-quantum
/// key exchange. The one provider that has it is a second, far larger library of C and assembly, and
/// what a later attacker could so read is short-lived tokens and data that is encrypted once more,
/// with X25519 as well.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn google_tls_config() -> Result<Arc<ClientConfig>, &'static str> {
    tls_config_with_roots(&GOOGLE_ROOTS)
}

/// TLS 1.3 only, with `roots` as the only authorities. They come from the caller, never from the
/// environment or a disk.
pub fn tls_config_with_roots(roots: &[&[u8]]) -> Result<Arc<ClientConfig>, &'static str> {
    let mut store = RootCertStore::empty();
    for root in roots {
        let added = store.add(CertificateDer::from(*root));
        added.map_err(|_| "tls_bad_root")?;
    }
    ensure(!store.is_empty(), "tls_no_roots")?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13]);
    let config = config.map_err(|_| "tls_config")?;
    let mut config = config.with_root_certificates(store).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    // The default too, but written here so that no key is ever in a file that `SSLKEYLOGFILE` names.
    config.key_log = Arc::new(NoKeyLog);
    Ok(Arc::new(config))
}

/// How long one request may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// To each address, with the handshake there.
    pub connect: Duration,
    /// Without one byte, in either direction.
    pub idle: Duration,
    /// All of it: connecting, the request, and reading the answer.
    pub total: Duration,
}

/// Somebody PID 1 may talk to: the name that goes in `Host`, where it is, and whether it must prove
/// that name.
#[derive(Clone)]
pub struct Endpoint {
    host: String,
    addrs: Vec<SocketAddr>,
    /// Which address to try first: the last one that worked. Everybody with this endpoint shares it.
    first: Arc<AtomicUsize>,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
}

impl Endpoint {
    /// Cloud Storage, over Private Google Access.
    pub fn storage(tls: &Arc<ClientConfig>) -> Result<Self, &'static str> {
        Self::google(STORAGE_HOST, tls)
    }

    /// A service of Cloud Run, over Private Google Access. `host` is only the name: `<service>.run.app`.
    pub fn cloud_run(host: &str, tls: &Arc<ClientConfig>) -> Result<Self, &'static str> {
        let service = host.strip_suffix(RUN_DOMAIN);
        ensure(service.is_some_and(is_dns_name), "host_not_allowed")?;
        Self::google(host, tls)
    }

    fn google(host: &str, tls: &Arc<ClientConfig>) -> Result<Self, &'static str> {
        let addrs = PGA_IPS.map(|ip| SocketAddr::from((ip, HTTPS_PORT)));
        Self::https(host, addrs.into(), tls)
    }

    /// A stand-in on this very machine that proves the name `host`, for tests. No other address is
    /// possible here, so nothing that calls this can send a token anywhere.
    pub fn loopback(
        host: &str,
        addr: SocketAddr,
        tls: &Arc<ClientConfig>,
    ) -> Result<Self, &'static str> {
        ensure(addr.ip().is_loopback(), "host_not_allowed")?;
        ensure(is_dns_name(host), "host_not_allowed")?;
        Self::https(host, vec![addr], tls)
    }

    fn https(
        host: &str,
        addrs: Vec<SocketAddr>,
        tls: &Arc<ClientConfig>,
    ) -> Result<Self, &'static str> {
        let name = ServerName::try_from(host.to_string()).map_err(|_| "host_not_allowed")?;
        Ok(Self {
            host: host.into(),
            addrs,
            first: Arc::default(),
            tls: Some((Arc::clone(tls), name)),
        })
    }

    /// Plain HTTP: the VM's own metadata server, or a broker in the VPC. The addresses are private or
    /// link-local, so nothing leaves the network in the clear.
    pub fn plain(addr: SocketAddrV4) -> Result<Self, &'static str> {
        let ip = addr.ip();
        let near = ip.is_private() || ip.is_loopback() || addr == METADATA_ADDR;
        ensure(near && addr.port() != 0, "host_not_allowed")?;
        // As every browser and `curl` write it: the metadata server may refuse a name with the usual port.
        let host = match addr.port() {
            HTTP_PORT => ip.to_string(),
            _ => addr.to_string(),
        };
        Ok(Self {
            host,
            addrs: vec![addr.into()],
            first: Arc::default(),
            tls: None,
        })
    }

    /// What `Host` says: the name or address, and the port only if it is not the usual one.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Tries each address in turn, beginning with the one that worked last, until one is reached. With TLS
    /// that is only one that has proved its name. All of them are the same service, so one that cannot is
    /// broken, and says nothing about the others.
    pub fn connect(&self, limits: &Limits) -> Result<Connection, &'static str> {
        self.connect_until(limits, Instant::now() + limits.total)
    }

    /// Like [`Self::connect`], capped directly at the caller's absolute `deadline` without
    /// reconstructing it from a relative `Duration`, so scheduling delays cannot extend the bound.
    pub fn connect_until(
        &self,
        limits: &Limits,
        deadline: Instant,
    ) -> Result<Connection, &'static str> {
        let deadline = deadline.min(Instant::now() + limits.total);
        let (first, count) = (self.first.load(Ordering::Relaxed), self.addrs.len());
        let mut why = CONNECT_FAILED;
        for at in (0..count).map(|i| (first + i) % count) {
            let code = match self.reach(&self.addrs[at], limits, deadline) {
                Ok(connection) => {
                    self.first.store(at, Ordering::Relaxed);
                    return Ok(connection);
                }
                // That is this VM's own clock, so the others would be refused as well.
                Err(NOT_VALID_YET) => return Err(NOT_VALID_YET),
                Err(code) => code,
            };
            // Also if no time is left for the others now: the next request must not begin here again.
            let (now, relaxed) = ((at + 1) % count, Ordering::Relaxed);
            let _ = self.first.compare_exchange(at, now, relaxed, relaxed);
            // A failed handshake says more than an address where nobody answers.
            if why == CONNECT_FAILED {
                why = code;
            }
        }
        Err(why)
    }

    /// Connects to one of the addresses, with the handshake if there is one.
    fn reach(
        &self,
        addr: &SocketAddr,
        limits: &Limits,
        deadline: Instant,
    ) -> Result<Connection, &'static str> {
        let until = deadline.min(Instant::now() + limits.connect);
        let patience = until.saturating_duration_since(Instant::now());
        // Zero would be an error of another kind, not a short wait.
        ensure(!patience.is_zero(), CONNECT_FAILED)?;
        let tcp = TcpStream::connect_timeout(addr, patience).map_err(|_| CONNECT_FAILED)?;
        tcp.set_nodelay(true).map_err(|_| CONNECT_FAILED)?;
        let mut tcp = DeadlineStream {
            tcp,
            idle: limits.idle,
            deadline,
        };
        let Some((config, name)) = &self.tls else {
            return Ok(Connection::Plain(tcp));
        };
        let session = ClientConnection::new(Arc::clone(config), name.clone());
        let mut session = session.map_err(|_| "tls_config")?;
        // One that takes the connection and then says nothing must leave time for the next address.
        tcp.deadline = until;
        while session.is_handshaking() {
            session.complete_io(&mut tcp).map_err(|e| refusal(&e))?;
        }
        tcp.deadline = deadline;
        Ok(Connection::Tls(Box::new(StreamOwned::new(session, tcp))))
    }
}

const CONNECT_FAILED: &str = "connect_failed";
const NOT_VALID_YET: &str = "tls_not_valid_yet";

/// Why a handshake failed. rustls wraps its own refusals as `InvalidData`. A certificate from the
/// future has a code of its own: a VM that has just started may not have set its clock yet, and
/// whoever asks again in a few seconds, as `persist` does, gets through.
fn refusal(error: &io::Error) -> &'static str {
    let inner = error.get_ref().and_then(|e| e.downcast_ref());
    match inner {
        Some(rustls::Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        )) => NOT_VALID_YET,
        _ if error.kind() == ErrorKind::InvalidData => "tls_refused",
        _ => "tls_handshake_failed",
    }
}

/// Dot-separated labels of lower-case letters, digits and hyphens.
fn is_dns_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(plain)
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    name.len() <= 253 && name.split('.').all(label)
}

/// Lies under TLS and HTTP alike, so the one deadline covers the connect, the handshake, the request,
/// the answer's head and its body. Sets the socket's timeout before every read and write, to `idle` or
/// to what is left until the deadline: a peer that trickles bytes can hold it no longer than that.
pub struct DeadlineStream {
    tcp: TcpStream,
    idle: Duration,
    deadline: Instant,
}

impl DeadlineStream {
    fn patience(&self) -> io::Result<Option<Duration>> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        ensure(!left.is_zero(), "deadline").map_err(|_| ErrorKind::TimedOut)?;
        Ok(Some(left.min(self.idle)))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(self.patience()?)?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(self.patience()?)?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

pub enum Connection {
    Plain(DeadlineStream),
    Tls(Box<StreamOwned<ClientConnection, DeadlineStream>>),
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::{authority, authority_between, serve, Reply};
    use crate::http_client::{persist, HttpError};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;
    use std::thread;
    use tl_tee_core::crypto::sha256_hex;

    const QUICK: Limits = Limits {
        connect: Duration::from_secs(5),
        idle: Duration::from_secs(5),
        total: Duration::from_secs(10),
    };

    /// Accepts one connection, says who it was meant for, and sends back what it reads first.
    fn echo(config: Arc<ServerConfig>) -> (SocketAddr, thread::JoinHandle<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(QUICK.idle)).unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
            let mut data = [0; 64];
            let n = tls.read(&mut data).ok()?;
            assert_eq!(
                tls.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(tls.conn.alpn_protocol(), None, "the stand-in names none");
            tls.write_all(&data[..n]).unwrap();
            tls.conn.server_name().map(str::to_string)
        });
        (addr, server)
    }

    #[test]
    fn the_embedded_roots_are_googles_and_all_of_them_load() {
        let want = [
            "2a575471e31340bc21581cbd2cf13e158463203ece94bcf9d3cc196bf09a5472",
            "c45d7bb08e6d67e62e4235110b564e5f78fd92ef058c840aea4e6455d7585c60",
            "15d5b8774619ea7d54ce1ca6d0b0c403e037a917f131e8a04e1e6b7a71babce5",
            "71cca5391f9e794b04802530b363e121da8a3043bb26662fea4dca7fc951a4bd",
        ];
        assert_eq!(GOOGLE_ROOTS.map(sha256_hex), want);
        let mut store = RootCertStore::empty();
        let roots = GOOGLE_ROOTS.map(CertificateDer::from);
        assert_eq!(store.add_parsable_certificates(roots), (4, 0));
        assert!(roots_are_their_own_issuers());
        assert_eq!(tls_config_with_roots(&[]).err(), Some("tls_no_roots"));
        let broken = tls_config_with_roots(&[b"no certificate"]);
        assert_eq!(broken.err(), Some("tls_bad_root"));
    }

    /// The subject comes right after the issuer and the validity, so a self-signed one is there twice.
    fn roots_are_their_own_issuers() -> bool {
        GOOGLE_ROOTS.iter().all(|root| {
            let mut store = RootCertStore::empty();
            store.add(CertificateDer::from(*root)).unwrap();
            let subject = store.roots[0].subject.as_ref();
            root.windows(subject.len())
                .filter(|w| *w == subject)
                .count()
                == 2
        })
    }

    /// DC-6.
    #[test]
    fn a_connection_keeps_and_tells_nothing_of_its_keys() {
        let config = google_tls_config().unwrap();
        assert_eq!(config.alpn_protocols, [b"http/1.1"]);
        assert!(!config.enable_early_data && !config.key_log.will_log("CLIENT_TRAFFIC_SECRET_0"));
        assert!(format!("{:?}", config.resumption).contains("Disabled"));
    }

    /// DC-7: the clock of a VM that has just started may be behind for some seconds.
    #[test]
    fn a_certificate_from_the_future_is_asked_for_again() {
        let refused = |years| {
            let (root, server) = authority_between(&["scheduler.test"], years);
            let ours = tls_config_with_roots(&[&root]).unwrap();
            let (addr, echo) = echo(server);
            let endpoint = Endpoint::loopback("scheduler.test", addr, &ours).unwrap();
            let refused = endpoint.connect(&QUICK).err();
            assert_eq!(echo.join().unwrap(), None, "nothing was sent");
            refused
        };
        assert_eq!(refused([2090, 2099]), Some("tls_not_valid_yet"));
        assert_eq!(refused([2001, 2002]), Some("tls_refused"));
        let mut tries = 0;
        let reached = persist(Duration::from_millis(1), || {
            tries += 1;
            if tries < 4 {
                return Err(HttpError::from("tls_not_valid_yet"));
            }
            Ok(())
        });
        assert_eq!((reached, tries), (Ok(()), 4));
    }

    /// Counts the connections that it takes and closes before any handshake.
    fn hangs_up() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, count) = (
            listener.local_addr().unwrap(),
            Arc::new(AtomicUsize::new(0)),
        );
        let seen = Arc::clone(&count);
        thread::spawn(move || {
            for tcp in listener.incoming() {
                seen.fetch_add(1, Ordering::SeqCst);
                drop(tcp);
            }
        });
        (addr, count)
    }

    /// DC-AUD-04: any one of Google's four addresses may be down, or answer and then fail.
    #[test]
    fn an_address_that_fails_is_passed_over_and_not_tried_first_again() {
        const HOST: &str = "scheduler.test";
        let (root, good) = authority(&[HOST]);
        let ours = tls_config_with_roots(&[&root]).unwrap();
        let good = serve(Some(good), |_| Reply::new(200, ""));
        let impostor = serve(Some(authority(&[HOST]).1), |_| {
            panic!("it was sent something")
        });
        let early = authority_between(&[HOST], [2090, 2099]);
        let refused = {
            let closed = TcpListener::bind("127.0.0.1:0").unwrap();
            closed.local_addr().unwrap()
        };
        let (hangs_up, count) = hangs_up();
        let (good, impostor) = (good.addr.into(), impostor.addr.into());
        let endpoint = |addrs: &[SocketAddr], tls| {
            let mut endpoint = Endpoint::loopback(HOST, good, tls).unwrap();
            endpoint.addrs = addrs.to_vec();
            endpoint
        };
        let first = |endpoint: &Endpoint| endpoint.first.load(Ordering::Relaxed);

        // Past one that refuses TCP and two that fail in the handshake.
        let all = endpoint(&[refused, hangs_up, impostor, good], &ours);
        assert!(all.connect(&QUICK).is_ok());
        assert_eq!((first(&all), count.load(Ordering::SeqCst)), (3, 1));
        // From then on it begins with the one that worked, and so does whoever shares the endpoint.
        for _ in 0..3 {
            assert!(all.clone().connect(&QUICK).is_ok());
        }
        assert_eq!((first(&all), count.load(Ordering::SeqCst)), (3, 1));
        // It goes round: the last one is not the end.
        let round = endpoint(&[good, hangs_up], &ours);
        round.first.store(1, Ordering::Relaxed);
        assert!(round.connect(&QUICK).is_ok());
        assert_eq!((first(&round), count.load(Ordering::SeqCst)), (0, 2));

        for (addrs, want) in [
            (&[refused, refused][..], "connect_failed"),
            (&[refused, impostor], "tls_refused"),
            (&[impostor, refused], "tls_refused"),
        ] {
            assert_eq!(endpoint(addrs, &ours).connect(&QUICK).err(), Some(want));
        }

        // The clock is this VM's: no other address is asked, and the caller waits and asks again.
        let future = tls_config_with_roots(&[&early.0]).unwrap();
        let server = serve(Some(early.1), |_| Reply::new(200, ""));
        let before = count.load(Ordering::SeqCst);
        let both = endpoint(&[server.addr.into(), hangs_up], &future);
        assert_eq!(both.connect(&QUICK).err(), Some("tls_not_valid_yet"));
        assert_eq!((first(&both), count.load(Ordering::SeqCst)), (0, before));
    }

    /// One that takes a connection and is then silent may not use up the time of the others.
    #[test]
    fn a_handshake_that_hangs_leaves_time_for_the_next_address() {
        const HOST: &str = "scheduler.test";
        let (root, good) = authority(&[HOST]);
        let good = serve(Some(good), |_| Reply::new(200, ""));
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = tls_config_with_roots(&[&root]).unwrap();
        let mut endpoint = Endpoint::loopback(HOST, good.addr.into(), &ours).unwrap();
        endpoint.addrs.insert(0, silent.local_addr().unwrap());
        let limits = Limits {
            connect: Duration::from_millis(500),
            ..QUICK
        };
        assert!(endpoint.connect(&limits).is_ok());
        assert_eq!(endpoint.first.load(Ordering::Relaxed), 1);
        // With no time left for a second address, the next request still begins there.
        endpoint.first.store(0, Ordering::Relaxed);
        let limits = Limits {
            total: Duration::from_millis(100),
            ..QUICK
        };
        assert!(endpoint.connect(&limits).is_err());
        assert_eq!(endpoint.first.load(Ordering::Relaxed), 0, "it came round");
    }

    #[test]
    fn a_server_must_prove_its_name_under_a_known_root() {
        let (root, server) = authority(&[STORAGE_HOST, "scheduler.test"]);
        let ours = tls_config_with_roots(&[&root]).unwrap();
        for host in [STORAGE_HOST, "scheduler.test"] {
            let (addr, echo) = echo(Arc::clone(&server));
            let endpoint = Endpoint::loopback(host, addr, &ours).unwrap();
            let mut connection = endpoint.connect(&QUICK).unwrap();
            connection.write_all(b"hello").unwrap();
            connection.flush().unwrap();
            let mut got = [0; 5];
            connection.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"hello");
            assert_eq!(echo.join().unwrap().as_deref(), Some(host), "the name sent");
        }
        // Another name, another authority, and Google's own roots: each refuses the stand-in.
        let other = tls_config_with_roots(&[&authority(&["x.test"]).0]).unwrap();
        for (host, config) in [
            ("other.test", &ours),
            (STORAGE_HOST, &other),
            (STORAGE_HOST, &google_tls_config().unwrap()),
        ] {
            let (addr, echo) = echo(Arc::clone(&server));
            let endpoint = Endpoint::loopback(host, addr, config).unwrap();
            assert_eq!(endpoint.connect(&QUICK).err(), Some("tls_refused"));
            assert_eq!(echo.join().unwrap(), None, "nothing was sent");
        }
    }

    /// No TLS 1.2 is compiled in on either side, so the server's answer is written out here.
    #[test]
    fn tls_1_2_is_neither_offered_nor_accepted() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut hello = vec![0; 5];
            tcp.read_exact(&mut hello).unwrap();
            hello = vec![0; usize::from(u16::from_be_bytes([hello[3], hello[4]]))];
            tcp.read_exact(&mut hello).unwrap();
            // A ServerHello of version 3.3 (TLS 1.2) for ECDHE-RSA-AES128-GCM-SHA256, no extensions.
            let answer = [&[3, 3][..], &[7; 32], &[0, 0xc0, 0x2f, 0]].concat();
            let len = answer.len() as u8;
            let answer = [&[2, 0, 0, len][..], &answer].concat();
            let record = [&[22, 3, 3, 0, len + 4][..], &answer].concat();
            tcp.write_all(&record).unwrap();
            let _ = tcp.read(&mut [0; 64]);
            hello
        });
        let endpoint = Endpoint::loopback(STORAGE_HOST, addr, &google_tls_config().unwrap());
        let refused = endpoint.unwrap().connect(&QUICK);
        assert_eq!(refused.err(), Some("tls_refused"));
        // `supported_versions` with one entry, 3.4.
        let only_1_3 = [0, 43, 0, 3, 2, 3, 4];
        let hello = server.join().unwrap();
        assert!(hello.windows(7).any(|w| w == only_1_3), "{hello:?}");
    }

    #[test]
    fn https_goes_to_googles_private_addresses_and_to_no_other_name() {
        let tls = google_tls_config().unwrap();
        let service = "teegen-ab12-uc.a.run.app";
        for (host, endpoint) in [
            (STORAGE_HOST, Endpoint::storage(&tls).unwrap()),
            (service, Endpoint::cloud_run(service, &tls).unwrap()),
        ] {
            assert_eq!(endpoint.host(), host);
            let want = [8, 9, 10, 11].map(|n| SocketAddr::from(([199, 36, 153, n], 443)));
            assert_eq!(endpoint.addrs, want);
            let (_, name) = endpoint.tls.unwrap();
            assert_eq!(name.to_str(), host, "the name it must prove");
        }
        for host in [
            "",
            "run.app",
            ".run.app",
            "example.com",
            "metadata.google.internal",
            "www.googleapis.com",
            "storage.googleapis.com",
            "storage.googleapis.com.",
            "storage.googleapis.com.evil.com",
            "evilstorage.googleapis.com",
            "x.run.app.evil.com",
            "x.run.app:444",
            "x.run.app/",
            "x.run.app?a",
            "x.run.app#a",
            "x.run.app\r\nX: y",
            "a@x.run.app",
            "a/x.run.app",
            "a..run.app",
            "-a.run.app",
            "A.run.app",
            "10.0.0.1",
        ] {
            let refused = Endpoint::cloud_run(host, &tls).err();
            assert_eq!(refused, Some("host_not_allowed"), "{host}");
        }
        let outside = "10.0.0.1:443".parse().unwrap();
        let refused = Endpoint::loopback(STORAGE_HOST, outside, &tls).err();
        assert_eq!(refused, Some("host_not_allowed"));
    }

    #[test]
    fn plain_http_stays_in_the_network() {
        for (addr, ok) in [
            ("169.254.169.254:80", true),
            ("10.128.0.5:8443", true),
            ("192.168.1.1:80", true),
            ("127.0.0.1:1", true),
            ("169.254.169.254:8080", false),
            ("169.254.1.1:80", false),
            ("8.8.8.8:80", false),
            ("199.36.153.8:80", false),
            ("0.0.0.0:80", false),
            ("10.0.0.1:0", false),
        ] {
            let endpoint = Endpoint::plain(addr.parse().unwrap());
            assert_eq!(endpoint.is_ok(), ok, "{addr}");
        }
    }

    /// BU-03: the metadata server is asked for as `169.254.169.254`, and every other port is named.
    #[test]
    fn the_usual_port_is_not_in_the_host_header() {
        let plain = |addr: &str| Endpoint::plain(addr.parse().unwrap()).unwrap();
        for (addr, want) in [
            ("169.254.169.254:80", "169.254.169.254"),
            ("10.128.0.5:80", "10.128.0.5"),
            ("10.128.0.5:8443", "10.128.0.5:8443"),
            ("10.128.0.5:443", "10.128.0.5:443"),
            ("10.128.0.5:8080", "10.128.0.5:8080"),
        ] {
            assert_eq!(plain(addr).host(), want);
        }
        let tls = google_tls_config().unwrap();
        for endpoint in [
            Endpoint::storage(&tls),
            Endpoint::cloud_run("a.run.app", &tls),
        ] {
            let endpoint = endpoint.unwrap();
            assert!(endpoint.addrs.iter().all(|addr| addr.port() == 443));
            assert!(!endpoint.host().contains(':'), "{}", endpoint.host());
        }
    }

    #[test]
    fn a_silent_or_slow_peer_ends_at_the_limits() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            panic!("an IPv4 address")
        };
        let ms = Duration::from_millis;
        for (idle, total) in [(ms(50), ms(5000)), (ms(5000), ms(50))] {
            let limits = Limits {
                connect: ms(5000),
                idle,
                total,
            };
            let mut connection = Endpoint::plain(addr).unwrap().connect(&limits).unwrap();
            let started = Instant::now();
            assert!(connection.read(&mut [0]).is_err());
            assert!(started.elapsed() < ms(4000));
        }
        // One byte at a time, each well within `idle`.
        let server = thread::spawn(move || {
            let _silent = [listener.accept(), listener.accept()];
            let (mut tcp, _) = listener.accept().unwrap();
            while tcp.write_all(b"x").is_ok() {
                thread::sleep(ms(5));
            }
        });
        let limits = Limits {
            total: ms(200),
            ..QUICK
        };
        let mut connection = Endpoint::plain(addr).unwrap().connect(&limits).unwrap();
        let started = Instant::now();
        let refused = connection.read_to_end(&mut Vec::new()).unwrap_err();
        let kinds = [ErrorKind::TimedOut, ErrorKind::WouldBlock];
        assert!(kinds.contains(&refused.kind()), "{refused}");
        assert!(started.elapsed() < ms(4000));
        drop(connection);
        server.join().unwrap();
    }

    #[test]
    fn connect_until_enforces_caller_instant_directly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            panic!("an IPv4 address")
        };
        let endpoint = Endpoint::plain(addr).unwrap();
        let long = Limits {
            connect: Duration::from_secs(30),
            idle: Duration::from_secs(30),
            total: Duration::from_secs(30),
        };
        // Already-passed caller deadline must fail immediately without connecting.
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        assert_eq!(
            endpoint.connect_until(&long, past).err(),
            Some(CONNECT_FAILED)
        );
        assert!(started.elapsed() < Duration::from_millis(200));

        // Short caller deadline caps read lifetime even when `limits.total` is 30 s.
        let deadline = Instant::now() + Duration::from_millis(80);
        let mut conn = endpoint.connect_until(&long, deadline).unwrap();
        let err = conn.read(&mut [0]).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
            "{err}"
        );
        assert!(Instant::now() < deadline + Duration::from_secs(1));
    }
}
