//! The raw Transport V1 relay leg for source-address-independent deployments.
//!
//! The session owner enforces route eligibility and admission. Deployments
//! requiring an origin IP allowlist, path attestation, or a mandatory proxy
//! cannot use this leg.

use super::control::{client_tls_config, ControlError, Trust};
use quinn::{
    congestion::CubicConfig,
    crypto::rustls::{HandshakeData, NoInitialCipherSuite, QuicClientConfig, QuicServerConfig},
    ClientConfig, ConnectError, Connection, ConnectionError, ConnectionStats, Dir, Endpoint,
    EndpointConfig, Incoming, ServerConfig, Side, StreamId, TokioRuntime, TransportConfig, VarInt,
};
pub use quinn::{RecvStream, SendStream};
use rustls::{client::Resumption, crypto::ring, version::TLS13};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::{
    convert::TryFrom,
    io,
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    runtime::Handle,
    time,
};

const ALPN: &[u8] = b"rustdesk-relay/1";
const WINDOW_BYTES: u32 = 64 * 1024;
const MAX_IDLE_MS: u32 = 90_000;
const MAX_PENDING_INITIALS: usize = 128;

#[derive(Debug, Error)]
pub enum QuicError {
    #[error("Transport V1 QUIC requires an offered TLS DNS name")]
    InvalidTlsName,
    #[error("Could not configure Transport V1 QUIC client trust: {0}")]
    ClientTrust(#[source] ControlError),
    #[error("Could not configure Transport V1 QUIC server TLS: {0}")]
    ServerTls(#[from] rustls::Error),
    #[error("Could not configure Transport V1 QUIC packet protection: {0}")]
    QuicTls(#[from] NoInitialCipherSuite),
    #[error("Transport V1 QUIC requires ALPN rustdesk-relay/1")]
    UnexpectedAlpn,
    #[error("Transport V1 QUIC requires client bidirectional stream 0")]
    UnexpectedStream,
    #[error("Transport V1 QUIC requires address validation before accepting an Initial")]
    UnvalidatedIncoming,
    #[error("The Transport V1 QUIC Initial already carries a Retry token")]
    RetryUnavailable,
    #[error("Could not start Transport V1 QUIC: {0}")]
    Connect(#[from] ConnectError),
    #[error("Transport V1 QUIC connection failed: {0}")]
    Connection(#[from] ConnectionError),
    #[error("Transport V1 QUIC setup timed out")]
    Timeout(#[from] time::error::Elapsed),
    #[error("Transport V1 QUIC socket failed: {0}")]
    Io(#[from] io::Error),
}

/// Dial the offered relay within one deadline using a dedicated, pre-bound UDP socket.
/// The first bytes written on the returned stream make it visible to the relay.
pub async fn dial(
    socket: UdpSocket,
    relay: SocketAddr,
    tls_name: &str,
    trust: &Trust,
    timeout: Duration,
) -> Result<(LegControl, QuicDuplex), QuicError> {
    if !matches!(ServerName::try_from(tls_name), Ok(ServerName::DnsName(_))) {
        return Err(QuicError::InvalidTlsName);
    }
    let mut tls = client_tls_config(trust, ALPN).map_err(QuicError::ClientTrust)?;
    tls.resumption = Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport_config(0));

    check_address_family(&socket, relay)?;
    let endpoint = new_endpoint(socket, None)?;
    time::timeout(timeout, async {
        let connection = endpoint.connect_with(config, relay, tls_name)?.await?;
        let established_at = time::Instant::now();
        require_alpn(&connection)?;
        let (send, recv) = connection.open_bi().await?;
        let stream = QuicDuplex::new(send, recv)?;
        Ok((
            LegControl {
                connection,
                client_endpoint: Some(endpoint),
                established_at,
            },
            stream,
        ))
    })
    .await?
}

/// A dedicated client endpoint prepared before final route authorization.
pub struct PreparedDial {
    endpoint: Endpoint,
    config: ClientConfig,
    relay: SocketAddr,
    tls_name: String,
}

impl PreparedDial {
    pub fn new(
        socket: UdpSocket,
        relay: SocketAddr,
        tls_name: &str,
        trust: &Trust,
    ) -> Result<Self, QuicError> {
        if !matches!(ServerName::try_from(tls_name), Ok(ServerName::DnsName(_))) {
            return Err(QuicError::InvalidTlsName);
        }
        let mut tls = client_tls_config(trust, ALPN).map_err(QuicError::ClientTrust)?;
        tls.resumption = Resumption::disabled();
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        config.transport_config(transport_config(0));
        check_address_family(&socket, relay)?;
        Ok(Self {
            endpoint: new_endpoint(socket, None)?,
            config,
            relay,
            tls_name: tls_name.to_owned(),
        })
    }

    /// Closing this dedicated endpoint also terminates its handshake and original leg.
    pub fn close_handle(&self) -> impl FnOnce() + Send + 'static {
        let endpoint = self.endpoint.clone();
        move || endpoint.close(VarInt::from_u32(0), b"closed")
    }

    /// Submit the Initial under the caller's synchronous guard. Only completion is deferred.
    pub fn start(
        self,
    ) -> Result<
        impl std::future::Future<Output = Result<(LegControl, QuicDuplex), QuicError>>,
        QuicError,
    > {
        let connecting = self
            .endpoint
            .connect_with(self.config, self.relay, &self.tls_name)?;
        let endpoint = self.endpoint;
        Ok(async move {
            let connection = connecting.await?;
            let established_at = time::Instant::now();
            require_alpn(&connection)?;
            let (send, recv) = connection.open_bi().await?;
            Ok((
                LegControl {
                    connection,
                    client_endpoint: Some(endpoint),
                    established_at,
                },
                QuicDuplex::new(send, recv)?,
            ))
        })
    }
}

/// A relay listener on a pre-bound UDP socket, running on the caller's Tokio runtime.
pub struct QuicListener {
    endpoint: Endpoint,
}

impl QuicListener {
    pub fn bind(
        socket: UdpSocket,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, QuicError> {
        let mut tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_protocol_versions(&[&TLS13])?
                .with_no_client_auth()
                .with_single_cert(cert_chain, key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.max_early_data_size = 0;
        tls.send_tls13_tickets = 0;

        let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        config
            .transport_config(transport_config(1))
            .migration(true)
            .max_incoming(MAX_PENDING_INITIALS)
            .incoming_buffer_size(u64::from(WINDOW_BYTES))
            .incoming_buffer_size_total(1024 * 1024);
        Ok(Self {
            endpoint: new_endpoint(socket, Some(config))?,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Inspect an Initial before allocating a connection. Apply quotas and Retry rate limits here.
    pub async fn next_incoming(&self) -> Option<QuicIncoming> {
        self.endpoint.accept().await.map(QuicIncoming)
    }

    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"closed");
    }
}

/// An Initial awaiting the listener owner's admission decision.
pub struct QuicIncoming(Incoming);

impl QuicIncoming {
    pub fn remote_addr(&self) -> SocketAddr {
        self.0.remote_address()
    }

    /// A validated token proves return reachability at this initial address.
    pub fn remote_address_validated(&self) -> bool {
        self.0.remote_address_validated()
    }

    /// Ask an unvalidated client to return a Retry token.
    pub fn retry(self) -> Result<(), QuicError> {
        self.0.retry().map_err(|_| QuicError::RetryUnavailable)
    }

    pub fn refuse(self) {
        self.0.refuse();
    }

    /// Complete TLS and accept the first stream. The caller keeps its quota
    /// reserved for both phases and enforces the rest of its admission protocol.
    pub async fn accept(
        self,
        handshake_timeout: Duration,
        stream_timeout: Duration,
    ) -> Result<(LegControl, QuicDuplex), QuicError> {
        if !self.remote_address_validated() {
            return Err(QuicError::UnvalidatedIncoming);
        }
        let connection = time::timeout(handshake_timeout, self.0.accept()?).await??;
        let established_at = time::Instant::now();
        require_alpn(&connection)?;
        // Keep the original stream credit without granting a second stream when it closes.
        connection.set_max_concurrent_bi_streams(VarInt::from_u32(0));
        let (send, recv) =
            time::timeout_at(established_at + stream_timeout, connection.accept_bi()).await??;
        let stream = QuicDuplex::new(send, recv)?;
        Ok((
            LegControl {
                connection,
                client_endpoint: None,
                established_at,
            },
            stream,
        ))
    }
}

#[derive(Clone)]
pub struct LegControl {
    connection: Connection,
    client_endpoint: Option<Endpoint>,
    established_at: time::Instant,
}

impl LegControl {
    /// Rebind a dialed leg on its existing runtime and address family. The
    /// caller serializes route decisions and supplies a usable UDP socket.
    /// Quinn continues path validation asynchronously after installing the socket.
    pub fn rebind(&self, socket: UdpSocket) -> io::Result<()> {
        let endpoint = self.client_endpoint.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "only dialed QUIC legs can rebind",
            )
        })?;
        if let Some(error) = self.connection.close_reason() {
            return Err(error.into());
        }
        check_address_family(&socket, endpoint.local_addr()?)?;
        require_tokio()?;
        endpoint.rebind(socket)
    }

    /// Abort the leg and wake pending stream I/O. Buffered reads can still
    /// complete, so the session owner must fence application effects on close.
    pub fn close(&self) {
        self.connection.close(VarInt::from_u32(0), b"closed");
    }

    /// Keep the dialed leg's endpoint running long enough for its close frame to be sent.
    pub async fn drain_closed(&self, timeout: Duration) {
        let Some(endpoint) = &self.client_endpoint else {
            return;
        };
        if self.is_closed() && time::timeout(timeout, endpoint.wait_idle()).await.is_err() {
            log::trace!("QUIC close drain timed out");
        }
    }

    pub async fn closed(&self) -> ConnectionError {
        self.connection.closed().await
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Local time when TLS completed, before waiting for stream 0.
    pub fn established_at(&self) -> time::Instant {
        self.established_at
    }

    pub fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }

    /// Current peer tuple for diagnostics. This can change during path validation.
    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub fn stats(&self) -> ConnectionStats {
        self.connection.stats()
    }
}

/// A reliable ordered stream backed by Quinn's flow control.
///
/// A pending single write is cancellation safe. A cancelled `write_all` may
/// have accepted a prefix, so keep a write cursor or close the leg.
pub struct QuicDuplex {
    send: SendStream,
    recv: RecvStream,
}

impl QuicDuplex {
    fn new(send: SendStream, recv: RecvStream) -> Result<Self, QuicError> {
        if send.id() != StreamId::new(Side::Client, Dir::Bi, 0) {
            return Err(QuicError::UnexpectedStream);
        }
        Ok(Self { send, recv })
    }

    pub fn id(&self) -> StreamId {
        self.send.id()
    }

    /// Separate the original stream halves to observe peer resets and stops during forwarding.
    pub fn into_parts(self) -> (RecvStream, SendStream) {
        (self.recv, self.send)
    }
}

impl AsyncRead for QuicDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

fn require_alpn(connection: &Connection) -> Result<(), QuicError> {
    let data = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok());
    match data {
        Some(data) if data.protocol.as_deref() == Some(ALPN) => Ok(()),
        _ => Err(QuicError::UnexpectedAlpn),
    }
}

fn require_tokio() -> io::Result<()> {
    Handle::try_current().map_err(io::Error::other)?;
    Ok(())
}

fn new_endpoint(socket: UdpSocket, server: Option<ServerConfig>) -> io::Result<Endpoint> {
    require_tokio()?;
    Endpoint::new(
        EndpointConfig::default(),
        server,
        socket,
        Arc::new(TokioRuntime),
    )
}

fn check_address_family(socket: &UdpSocket, addr: SocketAddr) -> io::Result<()> {
    if socket.local_addr()?.is_ipv6() != addr.is_ipv6() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC socket address family does not match the leg",
        ));
    }
    Ok(())
}

fn transport_config(incoming_bidi_streams: u32) -> Arc<TransportConfig> {
    let window = VarInt::from_u32(WINDOW_BYTES);
    let mut config = TransportConfig::default();
    config
        .max_concurrent_bidi_streams(VarInt::from_u32(incoming_bidi_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_idle_timeout(Some(VarInt::from_u32(MAX_IDLE_MS).into()))
        .stream_receive_window(window)
        .receive_window(window)
        .send_window(u64::from(WINDOW_BYTES))
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .congestion_controller_factory(Arc::new(CubicConfig::default()));
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bytes_codec::BytesCodec,
        rendezvous_proto::{RelayAttachment, RelayReady, RendezvousMessage, TransportLegKind},
        tcp::{FramedStream, KxTranscript},
        Stream,
    };
    use bytes::{Bytes, BytesMut};
    use protobuf::Message;
    use rustls::AlertDescription;
    use rustls_pki_types::pem::PemObject;
    use sodiumoxide::crypto::secretbox::Key;
    use std::future::{poll_fn, Future};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::oneshot,
    };
    use tokio_util::codec::Encoder;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const BLOCKED: Duration = Duration::from_millis(100);
    const OPEN: &[u8] = b"admission\nread-ahead\n";

    fn socket() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    fn identity() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (
            vec![CertificateDer::from_pem_slice(LEAF_PEM).unwrap()],
            PrivateKeyDer::from_pem_slice(LEAF_KEY_PEM).unwrap(),
        )
    }

    fn listen() -> QuicListener {
        let (chain, key) = identity();
        QuicListener::bind(socket(), chain, key).unwrap()
    }

    async fn validated_incoming(listener: &QuicListener) -> QuicIncoming {
        let initial = listener.next_incoming().await.unwrap();
        assert!(!initial.remote_address_validated());
        let address = initial.remote_addr();
        initial.retry().unwrap();
        let initial = listener.next_incoming().await.unwrap();
        assert!(initial.remote_address_validated());
        assert_eq!(initial.remote_addr(), address);
        initial
    }

    async fn connect(
        listener: &QuicListener,
    ) -> (
        (LegControl, QuicDuplex),
        (LegControl, QuicDuplex),
        SocketAddr,
    ) {
        let udp = socket();
        let address = udp.local_addr().unwrap();
        let trust = Trust::ProvisionedPem(CA_PEM.to_vec());
        let (client, server) = tokio::join!(
            async {
                let (control, mut stream) = dial(
                    udp,
                    listener.local_addr().unwrap(),
                    "localhost",
                    &trust,
                    TEST_TIMEOUT,
                )
                .await
                .unwrap();
                stream.write_all(OPEN).await.unwrap();
                (control, stream)
            },
            async {
                validated_incoming(listener)
                    .await
                    .accept(TEST_TIMEOUT, TEST_TIMEOUT)
                    .await
                    .unwrap()
            },
        );
        (client, server, address)
    }

    #[tokio::test]
    async fn prepared_dial_submits_before_await_and_closes_during_handshake() {
        let listener = listen();
        let dial = PreparedDial::new(
            socket(),
            listener.local_addr().unwrap(),
            "localhost",
            &Trust::ProvisionedPem(CA_PEM.to_vec()),
        )
        .unwrap();
        let close = dial.close_handle();
        assert!(time::timeout(BLOCKED, listener.next_incoming())
            .await
            .is_err());
        let handshake = dial.start().unwrap();
        let _initial = time::timeout(TEST_TIMEOUT, listener.next_incoming())
            .await
            .unwrap()
            .unwrap();
        close();
        assert!(time::timeout(TEST_TIMEOUT, handshake)
            .await
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn quic_stream_keeps_coalesced_record_when_admission_cap_changes() {
        // Keep the two records in one QUIC packet while exercising a cap change.
        const ADMISSION_CAP: usize = 64;
        time::timeout(TEST_TIMEOUT, async {
            let listener = listen();
            let ((control, outgoing), (_, mut incoming), addr) = connect(&listener).await;
            let mut ready = RelayAttachment {
                version: 1,
                attempt_id: vec![1; 16].into(),
                ..Default::default()
            };
            ready.set_ready(RelayReady {
                pairing_id: vec![2; 16].into(),
                local_leg: TransportLegKind::TRANSPORT_LEG_KIND_QUIC.into(),
                ..Default::default()
            });
            let mut reply = RendezvousMessage::new();
            reply.set_relay_attachment(ready);
            let peer_record = Bytes::from_static(&[3; 128]);

            let mut codec = BytesCodec::new();
            let mut coalesced = BytesMut::new();
            codec
                .encode(reply.write_to_bytes().unwrap().into(), &mut coalesced)
                .unwrap();
            let peer_offset = coalesced.len();
            codec.encode(peer_record.clone(), &mut coalesced).unwrap();
            incoming.write_all(&coalesced).await.unwrap();

            let mut stream = Stream::from_quic(outgoing, addr, control);
            stream.set_max_packet_length(ADMISSION_CAP);
            let received = stream.next().await.unwrap().unwrap();
            assert_eq!(
                RendezvousMessage::parse_from_bytes(&received).unwrap(),
                reply
            );
            stream.set_max_packet_length(peer_record.len());
            assert_eq!(stream.next().await.unwrap().unwrap().freeze(), peer_record);

            stream.set_max_packet_length(ADMISSION_CAP);
            incoming.write_all(&coalesced[peer_offset..]).await.unwrap();
            let error = stream.next().await.unwrap().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn quic_stream_uses_peer_keys_and_owns_leg_close() {
        time::timeout(TEST_TIMEOUT, async {
            let listener = listen();
            let ((control, outgoing), (server, mut incoming), addr) = connect(&listener).await;
            incoming.read_exact(&mut [0; OPEN.len()]).await.unwrap();
            let mut peer = FramedStream::from(incoming, listener.local_addr().unwrap());
            let mut stream = Stream::from_quic(outgoing, addr, control);
            let observer = stream.quic_control().unwrap().clone();
            assert_eq!(stream.local_addr(), addr);
            assert!(!stream.is_secured());

            let transcript = KxTranscript {
                initiator_pk: &[1; 32],
                responder_pk: &[2; 32],
                advertised: 1,
                picked: 1,
            };
            stream
                .set_negotiated_key(Key([3; 32]), true, &transcript)
                .unwrap();
            peer.set_key_split(Key([3; 32]), false, &transcript)
                .unwrap();
            assert!(stream.is_secured());
            stream.send_raw(b"viewer".to_vec()).await.unwrap();
            assert_eq!(&peer.next().await.unwrap().unwrap()[..], b"viewer");
            peer.send_raw(b"host".to_vec()).await.unwrap();
            assert_eq!(&stream.next().await.unwrap().unwrap()[..], b"host");

            drop(stream);
            assert!(observer.is_closed());
            assert!(matches!(
                server.closed().await,
                ConnectionError::ApplicationClosed(_)
            ));
        })
        .await
        .unwrap();
    }

    async fn fill_window(stream: &mut QuicDuplex, bytes: &[u8]) -> usize {
        let window = WINDOW_BYTES as usize - OPEN.len();
        let mut offset = 0;
        while offset < window {
            let written = stream.write(&bytes[offset..]).await.unwrap();
            assert!(written > 0);
            offset += written;
            assert!(offset <= window);
        }
        offset
    }

    async fn report_pending<F: Future>(future: F, parked: oneshot::Sender<()>) -> F::Output {
        let mut parked = Some(parked);
        tokio::pin!(future);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            if result.is_pending() {
                if let Some(parked) = parked.take() {
                    parked.send(()).unwrap();
                }
            }
            result
        })
        .await
    }

    #[tokio::test]
    async fn rejects_untrusted_ca_wrong_dns_and_incompatible_alpn() {
        let unrelated_ca = include_bytes!("../../tests/data/websocket-cert.pem");
        for (name, ca, alert) in [
            ("wrong.example", CA_PEM, AlertDescription::BadCertificate),
            (
                "localhost",
                unrelated_ca.as_slice(),
                AlertDescription::UnknownCA,
            ),
        ] {
            let listener = listen();
            let trust = Trust::ProvisionedPem(ca.to_vec());
            let (client, _) = time::timeout(TEST_TIMEOUT, async {
                tokio::join!(
                    dial(
                        socket(),
                        listener.local_addr().unwrap(),
                        name,
                        &trust,
                        TEST_TIMEOUT,
                    ),
                    async {
                        validated_incoming(&listener)
                            .await
                            .accept(TEST_TIMEOUT, TEST_TIMEOUT)
                            .await
                    },
                )
            })
            .await
            .unwrap();
            match client {
                Err(QuicError::Connection(ConnectionError::TransportError(error))) => {
                    assert_eq!(
                        error.code,
                        quinn::TransportErrorCode::crypto(u8::from(alert))
                    );
                }
                Err(error) => panic!("unexpected dial error: {}", error),
                Ok(_) => panic!("server verification should have failed"),
            }
        }

        let trust = Trust::ProvisionedPem(CA_PEM.to_vec());
        let alert =
            quinn::TransportErrorCode::crypto(u8::from(AlertDescription::NoApplicationProtocol));
        for offered in [Vec::new(), vec![b"other-quic/1".to_vec()]] {
            let (chain, key) = identity();
            let mut tls =
                rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                    .with_protocol_versions(&[&TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .unwrap();
            tls.alpn_protocols = offered;
            let config =
                ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
            let server = new_endpoint(socket(), Some(config)).unwrap();
            let (client, _) = time::timeout(TEST_TIMEOUT, async {
                tokio::join!(
                    dial(
                        socket(),
                        server.local_addr().unwrap(),
                        "localhost",
                        &trust,
                        TEST_TIMEOUT,
                    ),
                    async { server.accept().await.unwrap().await },
                )
            })
            .await
            .unwrap();
            match client {
                Err(QuicError::UnexpectedAlpn) => (),
                Err(QuicError::Connection(ConnectionError::TransportError(error))) => {
                    assert_eq!(error.code, alert);
                }
                Err(QuicError::Connection(ConnectionError::ConnectionClosed(close))) => {
                    assert_eq!(close.error_code, alert);
                }
                Err(error) => panic!("unexpected dial error: {:?}", error),
                Ok(_) => panic!("a server without the relay ALPN should be rejected"),
            }
        }
    }

    #[tokio::test]
    async fn rebind_preserves_stream_bytes_after_partial_and_cancelled_writes() {
        fn require_duplex<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>() {}
        require_duplex::<QuicDuplex>();

        time::timeout(TEST_TIMEOUT, async {
            let listener = listen();
            let ((client, mut outgoing), (server, mut incoming), old_addr) =
                connect(&listener).await;
            let (client_id, server_id, stream_id) =
                (client.stable_id(), server.stable_id(), outgoing.id());
            assert_eq!(stream_id, incoming.id());
            assert_eq!(old_addr, server.remote_addr());

            let payload: Vec<_> = (0..2 * WINDOW_BYTES)
                .map(|byte| (byte % 251) as u8)
                .collect();
            let mut offset = fill_window(&mut outgoing, &payload).await;
            assert!(time::timeout(BLOCKED, outgoing.write(b"cancelled"))
                .await
                .is_err());

            let (mut reader, mut writer) = tokio::io::split(outgoing);
            let (parked, pending) = oneshot::channel();
            let send = async {
                offset += report_pending(writer.write(&payload[offset..]), parked)
                    .await
                    .unwrap();
                writer.write_all(&payload[offset..]).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let rebind_and_receive = async {
                pending.await.unwrap();
                let replacement = socket();
                let new_addr = replacement.local_addr().unwrap();
                assert_ne!(old_addr.port(), new_addr.port());
                client.rebind(replacement).unwrap();

                incoming.write_all(b"reverse").await.unwrap();
                let mut reverse = [0; 7];
                reader.read_exact(&mut reverse).await.unwrap();
                assert_eq!(&reverse, b"reverse");

                let mut received = Vec::new();
                incoming.read_to_end(&mut received).await.unwrap();
                assert_eq!(&received[..OPEN.len()], OPEN);
                assert_eq!(&received[OPEN.len()..], payload);
                assert_eq!(server.remote_addr(), new_addr);
            };
            tokio::join!(send, rebind_and_receive);

            assert_eq!(client.stable_id(), client_id);
            assert_eq!(server.stable_id(), server_id);
            assert_eq!(incoming.id(), stream_id);
            let reply = b"reply after rebind";
            incoming.write_all(reply).await.unwrap();
            let mut rebound_reply = [0; 18];
            reader.read_exact(&mut rebound_reply).await.unwrap();
            assert_eq!(&rebound_reply, reply);
            incoming.shutdown().await.unwrap();
            assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(incoming.send.stopped().await.unwrap(), None);
            assert_eq!(reader.unsplit(writer).id(), stream_id);
            assert!(time::timeout(BLOCKED, client.connection.open_bi())
                .await
                .is_err());
        })
        .await
        .expect("same-stream rebind and byte transfer must finish");
    }

    #[tokio::test]
    async fn close_wakes_blocked_reader_and_writer() {
        time::timeout(TEST_TIMEOUT, async {
            let listener = listen();
            let ((control, mut stream), _server, _) = connect(&listener).await;
            fill_window(&mut stream, &vec![0; WINDOW_BYTES as usize]).await;
            let (mut reader, mut writer) = tokio::io::split(stream);
            let (reader_parked, reader_pending) = oneshot::channel();
            let (writer_parked, writer_pending) = oneshot::channel();
            let blocked = tokio::spawn(async move {
                tokio::join!(
                    report_pending(reader.read_u8(), reader_parked),
                    report_pending(writer.write(b"blocked"), writer_parked),
                )
            });
            reader_pending.await.unwrap();
            writer_pending.await.unwrap();
            control.close();
            let (read, write) = time::timeout(Duration::from_millis(250), blocked)
                .await
                .expect("close must wake blocked stream I/O")
                .unwrap();
            assert!(read.is_err());
            assert!(write.is_err());
        })
        .await
        .expect("both stream halves must park before close");
    }

    // Test CA and leaf valid for localhost from 2020 through 2120.
    const CA_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBfDCCASGgAwIBAgIBATAKBggqhkjOPQQDAjAkMSIwIAYDVQQDDBlUcmFuc3Bv
cnQgVjEgUVVJQyB0ZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAw
MDAwWjAkMSIwIAYDVQQDDBlUcmFuc3BvcnQgVjEgUVVJQyB0ZXN0IENBMFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEwMcbQGCCm2T3SQcIJubpUdYvqghpNbFB5WdG
kztPoZWk8sKk0EOSDckWnGcPWdlXguU2AdCgQqmv2NMeGBL9qaNCMEAwDwYDVR0T
AQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFGrjJ115MD/SZS3o
fZE+MmLDotzbMAoGCCqGSM49BAMCA0kAMEYCIQCJR5fvMC3Px3CwhNd7rgPSiYhH
T6u5/r/HOa+YoJLwJQIhANo137dVIBrdLj8sk+gQuqYCgTCkuNJwTi5ZbMCLEZhJ
-----END CERTIFICATE-----
"#;
    const LEAF_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBtjCCAVygAwIBAgIBAjAKBggqhkjOPQQDAjAkMSIwIAYDVQQDDBlUcmFuc3Bv
cnQgVjEgUVVJQyB0ZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAw
MDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAAS0B9xbIGJxpwouJKvctrqWhPNpasOYlVG0o6gT6cuqtEvnwpmL8KwiI2n/
UQsgMNO4ZzcUHgjM/c6ZbwHYBafxo4GMMIGJMAwGA1UdEwEB/wQCMAAwDgYDVR0P
AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBQGA1UdEQQNMAuCCWxvY2Fs
aG9zdDAdBgNVHQ4EFgQUyQLQn7r49wZYOD1CYrP/X7732E0wHwYDVR0jBBgwFoAU
auMnXXkwP9JlLeh9kT4yYsOi3NswCgYIKoZIzj0EAwIDSAAwRQIgeilVmJFtVF9X
VD5la1Qu5+RNOVAEuCk3K4aAnHbrIwMCIQDi/e867+mnQPgzbldHS1cskWuRb508
Axy1u4++sNvSTQ==
-----END CERTIFICATE-----
"#;
    const LEAF_KEY_PEM: &[u8] = br#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7hfimpzu0bPq2hfb
IbdewE2ACCBtehQBs7bIt7j7p9ihRANCAAS0B9xbIGJxpwouJKvctrqWhPNpasOY
lVG0o6gT6cuqtEvnwpmL8KwiI2n/UQsgMNO4ZzcUHgjM/c6ZbwHYBafx
-----END PRIVATE KEY-----
"#;
}
