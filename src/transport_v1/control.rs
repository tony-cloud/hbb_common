use crate::rendezvous_proto::RendezvousMessage;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use protobuf::Message as _;
use rustls::{crypto::ring, version::TLS13, ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    convert::TryFrom,
    future::{poll_fn, Future},
    io,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use thiserror::Error;
use tokio::{net::TcpStream, time};
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_tungstenite::{client_async_with_config, WebSocketStream};
use tungstenite::{
    client::IntoClientRequest,
    error::CapacityError,
    handshake::client::Request,
    protocol::{Message, WebSocketConfig},
    Error as WebSocketError,
};
use url::Url;

const CONTROL_PATH: &str = "/ws/transport-v1";
const HTTP_1_1: &[u8] = b"http/1.1";
const MESSAGE_LIMIT: usize = 16 * 1024;

pub enum Trust {
    Platform,
    ProvisionedPem(Vec<u8>),
}

impl Trust {
    /// Validate a provisioned CA bundle. Platform trust is checked when connecting.
    pub fn validate(&self) -> Result<(), ControlError> {
        match self {
            Self::Platform => Ok(()),
            Self::ProvisionedPem(pem) => provisioned_roots(pem).map(|_| ()),
        }
    }
}

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("Transport V1 requires a wss URL with path /ws/transport-v1 and no credentials, query or fragment")]
    InvalidUrl,
    #[error("The provisioned CA bundle must contain only valid PEM certificates")]
    InvalidTrustBundle,
    #[error("Could not configure Transport V1 TLS: {0}")]
    TlsConfig(#[source] rustls::Error),
    #[error("Transport V1 certificate verification failed: {0}")]
    Certificate(#[source] io::Error),
    #[error("Transport V1 TLS handshake failed: {0}")]
    TlsHandshake(#[source] io::Error),
    #[error("The Transport V1 endpoint did not negotiate HTTP/1.1")]
    UnsupportedAlpn,
    #[error("Transport V1 WebSocket upgrade failed: {0}")]
    Upgrade(#[source] WebSocketError),
    #[error("Transport V1 connection timed out")]
    Timeout(#[from] time::error::Elapsed),
    #[error("Transport V1 I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("Transport V1 WebSocket failed: {0}")]
    WebSocket(#[source] WebSocketError),
    #[error("Transport V1 control message exceeds 16 KiB")]
    MessageTooLarge,
    #[error("Transport V1 requires binary WebSocket messages")]
    ExpectedBinary,
    #[error("Could not decode the Transport V1 control message: {0}")]
    Decode(#[source] protobuf::Error),
    #[error("Could not encode the Transport V1 control message: {0}")]
    Encode(#[source] protobuf::Error),
}

pub struct ControlClient {
    stream: WebSocketStream<TlsStream<TcpStream>>,
    receive_idle_timeout: Option<(Duration, time::Instant)>,
}

impl ControlClient {
    /// Validate the canonical WSS endpoint without opening a connection.
    pub fn validate_url(url: &Url) -> Result<(), ControlError> {
        control_endpoint(url).map(|_| ())
    }

    /// Connect to the canonical WSS endpoint represented by `url`.
    pub async fn connect(
        url: &Url,
        trust: &Trust,
        timeout: Duration,
    ) -> Result<Self, ControlError> {
        let (host, port, name, request) = control_endpoint(url)?;
        let tls = TlsConnector::from(Arc::new(client_tls_config(trust, HTTP_1_1)?));

        time::timeout(timeout, async {
            let tcp = TcpStream::connect((host, port)).await?;
            let stream = tls.connect(name, tcp).await.map_err(tls_error)?;
            if stream.get_ref().1.alpn_protocol() != Some(HTTP_1_1) {
                return Err(ControlError::UnsupportedAlpn);
            }
            let config = WebSocketConfig::default()
                .max_message_size(Some(MESSAGE_LIMIT))
                .max_frame_size(Some(MESSAGE_LIMIT));
            let (stream, _) = client_async_with_config(request, stream, Some(config))
                .await
                .map_err(|error| match error {
                    WebSocketError::Io(error) => ControlError::Io(error),
                    error => ControlError::Upgrade(error),
                })?;
            Ok(Self {
                stream,
                receive_idle_timeout: None,
            })
        })
        .await?
    }

    /// Arm a receive deadline that renews on each complete binary, ping or pong message.
    /// The deadline persists across receive calls and cancellation.
    pub fn set_receive_idle_timeout(&mut self, timeout: Duration) {
        self.receive_idle_timeout = time::Instant::now()
            .checked_add(timeout)
            .map(|deadline| (timeout, deadline));
    }

    pub async fn send(&mut self, message: &RendezvousMessage) -> Result<(), ControlError> {
        if message.compute_size() > MESSAGE_LIMIT as u64 {
            return Err(ControlError::MessageTooLarge);
        }
        let bytes = message.write_to_bytes().map_err(ControlError::Encode)?;
        self.stream
            .send(Message::Binary(bytes.into()))
            .await
            .map_err(websocket_error)
    }

    pub async fn recv(&mut self) -> Result<Option<RendezvousMessage>, ControlError> {
        self.recv_binary()
            .await?
            .map(|bytes| RendezvousMessage::parse_from_bytes(&bytes))
            .transpose()
            .map_err(ControlError::Decode)
    }

    /// Receive the original protobuf bytes so callers can check for ambiguous fields.
    pub async fn recv_binary(&mut self) -> Result<Option<Bytes>, ControlError> {
        loop {
            let message =
                receive_before_deadline(self.receive_idle_timeout, self.stream.next()).await?;
            if let Some((timeout, _)) = self.receive_idle_timeout {
                if matches!(
                    &message,
                    Some(Ok(Message::Binary(_) | Message::Ping(_) | Message::Pong(_)))
                ) {
                    self.set_receive_idle_timeout(timeout);
                }
            }
            match message {
                Some(Ok(Message::Binary(bytes))) => return Ok(Some(bytes)),
                Some(Ok(Message::Ping(_))) => {
                    receive_before_deadline(self.receive_idle_timeout, self.stream.flush())
                        .await?
                        .map_err(websocket_error)?;
                }
                Some(Ok(Message::Pong(_))) => (),
                Some(Ok(Message::Close(_))) => {
                    receive_before_deadline(self.receive_idle_timeout, self.stream.flush())
                        .await?
                        .map_err(websocket_error)?;
                    return Ok(None);
                }
                Some(Ok(_)) => return Err(ControlError::ExpectedBinary),
                Some(Err(error)) => return Err(websocket_error(error)),
                None => return Ok(None),
            }
        }
    }

    pub async fn close(&mut self) -> Result<(), ControlError> {
        self.stream.close(None).await.map_err(websocket_error)
    }
}

async fn receive_before_deadline<T>(
    idle_timeout: Option<(Duration, time::Instant)>,
    operation: impl Future<Output = T>,
) -> Result<T, ControlError> {
    match idle_timeout {
        Some((_, deadline)) => {
            tokio::pin!(operation);
            // Tokio polls the operation first, even if the deadline has already elapsed.
            let operation = poll_fn(|cx| {
                if time::Instant::now() >= deadline {
                    return Poll::Pending;
                }
                operation.as_mut().poll(cx)
            });
            Ok(time::timeout_at(deadline, operation).await?)
        }
        None => Ok(operation.await),
    }
}

fn control_endpoint(url: &Url) -> Result<(&str, u16, ServerName<'static>, Request), ControlError> {
    if url.scheme() != "wss"
        || url.path() != CONTROL_PATH
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ControlError::InvalidUrl);
    }
    let host = url.host_str().ok_or(ControlError::InvalidUrl)?;
    let host = host.trim_matches(&['[', ']'][..]);
    let port = url.port_or_known_default().filter(|port| *port != 0);
    let port = port.ok_or(ControlError::InvalidUrl)?;
    let name = ServerName::try_from(host)
        .map_err(|_| ControlError::InvalidUrl)?
        .to_owned();
    let request = url
        .as_str()
        .into_client_request()
        .map_err(|_| ControlError::InvalidUrl)?;
    Ok((host, port, name, request))
}

pub(super) fn client_tls_config(trust: &Trust, alpn: &[u8]) -> Result<ClientConfig, ControlError> {
    let builder = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(ControlError::TlsConfig)?;
    let builder = match trust {
        Trust::Platform => {
            #[cfg(target_os = "android")]
            if !crate::config::ANDROID_RUSTLS_PLATFORM_VERIFIER_INITIALIZED
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return Err(ControlError::TlsConfig(rustls::Error::General(
                    "Android platform verifier has not been initialized".into(),
                )));
            }
            builder
                .with_platform_verifier()
                .map_err(ControlError::TlsConfig)?
        }
        Trust::ProvisionedPem(pem) => builder.with_root_certificates(provisioned_roots(pem)?),
    };
    let mut config = builder.with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    Ok(config)
}

fn provisioned_roots(pem: &[u8]) -> Result<RootCertStore, ControlError> {
    let mut roots = RootCertStore::empty();
    let mut lines = std::str::from_utf8(pem)
        .map_err(|_| ControlError::InvalidTrustBundle)?
        .lines();
    let mut body = String::new();
    while let Some(begin) = lines.find(|line| !line.bytes().all(|byte| byte.is_ascii_whitespace()))
    {
        if begin != "-----BEGIN CERTIFICATE-----" {
            return Err(ControlError::InvalidTrustBundle);
        }
        body.clear();
        loop {
            match lines.next() {
                Some("-----END CERTIFICATE-----") => break,
                Some(line) => body.push_str(line),
                None => return Err(ControlError::InvalidTrustBundle),
            }
        }
        let der = STANDARD
            .decode(&body)
            .map_err(|_| ControlError::InvalidTrustBundle)?;
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| ControlError::InvalidTrustBundle)?;
    }
    if roots.is_empty() {
        return Err(ControlError::InvalidTrustBundle);
    }
    Ok(roots)
}

fn tls_error(error: io::Error) -> ControlError {
    let rustls_error = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>());
    match rustls_error {
        Some(rustls::Error::InvalidCertificate(_)) => ControlError::Certificate(error),
        Some(_) => ControlError::TlsHandshake(error),
        None => ControlError::Io(error),
    }
}

fn websocket_error(error: WebSocketError) -> ControlError {
    match error {
        WebSocketError::Io(error) => ControlError::Io(error),
        WebSocketError::Capacity(CapacityError::MessageTooLong { .. }) => {
            ControlError::MessageTooLarge
        }
        error => ControlError::WebSocket(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK, OVERWRITE_SETTINGS},
        rendezvous_proto::{
            RegisterPk, TransportDiscover, TransportNegotiation, TransportOffer, TransportResult,
            TransportStatus,
        },
        tls::{upsert_tls_cache, TlsType},
    };
    use rustls::ServerConfig;
    use rustls_pki_types::{pem::PemObject, PrivateKeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_tungstenite::accept_async;
    use tungstenite::protocol::frame::{
        coding::{Data, OpCode},
        Frame,
    };

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn tls_acceptor() -> TlsAcceptor {
        let leaf = CertificateDer::from_pem_slice(LEAF_PEM).unwrap();
        let key = PrivateKeyDer::from_pem_slice(LEAF_KEY_PEM).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        config.alpn_protocols = vec![HTTP_1_1.to_vec()];
        TlsAcceptor::from(Arc::new(config))
    }

    async fn listen() -> (TcpListener, Url) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "wss://{}{CONTROL_PATH}",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        (listener, url)
    }

    async fn accept(
        listener: &TcpListener,
    ) -> WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>> {
        let (tcp, _) = listener.accept().await.unwrap();
        accept_async(tls_acceptor().accept(tcp).await.unwrap())
            .await
            .unwrap()
    }

    async fn connected_pair() -> (
        ControlClient,
        WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
    ) {
        let (listener, url) = listen().await;
        let trust = Trust::ProvisionedPem(CA_PEM.to_vec());
        let (client, server) = time::timeout(TEST_TIMEOUT, async {
            tokio::join!(
                ControlClient::connect(&url, &trust, TEST_TIMEOUT),
                accept(&listener)
            )
        })
        .await
        .unwrap();
        (client.unwrap(), server)
    }

    #[tokio::test]
    async fn recv_binary_times_out_when_peer_is_silent() {
        let (mut client, _server) = connected_pair().await;
        client.set_receive_idle_timeout(Duration::from_millis(100));

        let result = time::timeout(TEST_TIMEOUT, client.recv_binary())
            .await
            .unwrap();
        assert!(matches!(result, Err(ControlError::Timeout(_))));
    }

    #[tokio::test]
    async fn recv_binary_stays_healthy_with_periodic_pings() {
        let (mut client, mut server) = connected_pair().await;
        client.set_receive_idle_timeout(Duration::from_millis(600));
        let expected = Bytes::from_static(b"control");

        let peer = async {
            for sequence in 0..3 {
                time::sleep(Duration::from_millis(250)).await;
                let payload = Bytes::from(vec![sequence]);
                server.send(Message::Ping(payload.clone())).await.unwrap();
                assert_eq!(server.next().await.unwrap().unwrap(), Message::Pong(payload));
            }
            server
                .send(Message::binary(expected.clone()))
                .await
                .unwrap();
        };
        let (result, ()) = time::timeout(TEST_TIMEOUT, async {
            tokio::join!(client.recv_binary(), peer)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), Some(expected));
    }

    #[tokio::test]
    async fn cancelled_receive_preserves_the_idle_deadline() {
        let (mut client, _server) = connected_pair().await;
        client.set_receive_idle_timeout(Duration::from_millis(600));
        let select_timeout = Duration::from_millis(400);

        assert!(time::timeout(select_timeout, client.recv_binary())
            .await
            .is_err());
        let result = time::timeout(select_timeout, client.recv_binary())
            .await
            .unwrap();
        assert!(matches!(result, Err(ControlError::Timeout(_))));
    }

    #[tokio::test]
    async fn recv_binary_times_out_with_a_queued_frame_after_the_deadline() {
        let (mut client, mut server) = connected_pair().await;
        let idle_timeout = Duration::from_millis(50);
        client.set_receive_idle_timeout(idle_timeout);
        time::sleep(idle_timeout).await;

        let result = time::timeout(TEST_TIMEOUT, async {
            server
                .send(Message::binary(Bytes::from_static(b"late")))
                .await
                .unwrap();
            let tcp = &client.stream.get_ref().get_ref().0;
            tcp.readable().await.unwrap();
            client.recv_binary().await
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(ControlError::Timeout(_))));
    }

    #[tokio::test]
    async fn verified_wss_exchanges_binary_messages_and_handles_ping_close() {
        let (listener, url) = listen().await;
        let mut discover = TransportNegotiation::new();
        discover.version = 1;
        discover.set_discover(TransportDiscover::new());
        let mut request = RendezvousMessage::new();
        request.set_transport_negotiation(discover);
        let mut offer = TransportNegotiation::new();
        offer.version = 1;
        offer.set_offer(TransportOffer::new());
        let mut reply = RendezvousMessage::new();
        reply.set_transport_negotiation(offer);

        let client = async {
            let trust = Trust::ProvisionedPem(CA_PEM.to_vec());
            let mut client = ControlClient::connect(&url, &trust, TEST_TIMEOUT)
                .await
                .unwrap();
            let mut oversized = RendezvousMessage::new();
            oversized.set_register_pk(RegisterPk {
                transport_capabilities: vec![0; MESSAGE_LIMIT].into(),
                ..Default::default()
            });
            assert!(matches!(
                client.send(&oversized).await,
                Err(ControlError::MessageTooLarge)
            ));
            client.send(&request).await.unwrap();
            assert_eq!(client.recv().await.unwrap().as_ref(), Some(&reply));
            assert_eq!(client.recv().await.unwrap(), None);
        };
        let server = async {
            let mut ws = accept(&listener).await;
            let received = ws.next().await.unwrap().unwrap();
            assert_eq!(received, Message::binary(request.write_to_bytes().unwrap()));
            ws.send(Message::Ping(b"control".as_slice().into()))
                .await
                .unwrap();
            assert_eq!(
                ws.next().await.unwrap().unwrap(),
                Message::Pong(b"control".as_slice().into())
            );
            ws.send(Message::binary(reply.write_to_bytes().unwrap()))
                .await
                .unwrap();
            ws.send(Message::Close(None)).await.unwrap();
            assert_eq!(ws.next().await.unwrap().unwrap(), Message::Close(None));
        };
        time::timeout(TEST_TIMEOUT, async { tokio::join!(client, server) })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn recv_binary_preserves_conflicting_control_results() {
        let (listener, url) = listen().await;
        let result = |status: TransportStatus| {
            let mut message = RendezvousMessage::new();
            let mut negotiation = TransportNegotiation {
                version: 1,
                attempt_id: vec![1; 16].into(),
                ..Default::default()
            };
            negotiation.set_result(TransportResult {
                status: status.into(),
                ..Default::default()
            });
            message.set_transport_negotiation(negotiation);
            message.write_to_bytes().unwrap()
        };
        let mut conflicting = result(TransportStatus::TRANSPORT_STATUS_REFUSED);
        conflicting.extend(result(TransportStatus::TRANSPORT_STATUS_UNSUPPORTED));
        let conflicting = Bytes::from(conflicting);

        let client = async {
            let trust = Trust::ProvisionedPem(CA_PEM.to_vec());
            let mut client = ControlClient::connect(&url, &trust, TEST_TIMEOUT)
                .await
                .unwrap();
            let received = client.recv_binary().await.unwrap().unwrap();
            assert_eq!(received, conflicting);
        };
        let server = async {
            let mut ws = accept(&listener).await;
            ws.send(Message::binary(conflicting.clone())).await.unwrap();
        };
        time::timeout(TEST_TIMEOUT, async { tokio::join!(client, server) })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn strict_trust_rejects_wrong_ca_and_name_with_legacy_fallback_enabled() {
        let (listener, url) = listen().await;
        assert!(ControlClient::validate_url(&url).is_ok());
        assert!(Trust::Platform.validate().is_ok());
        assert!(Trust::ProvisionedPem(CA_PEM.to_vec()).validate().is_ok());
        let mut wrong_name = url.clone();
        wrong_name.set_host(Some("localhost")).unwrap();
        let mut credentials = url.clone();
        credentials.set_username("unexpected").unwrap();
        for invalid in [
            credentials,
            url.join("/ws/legacy").unwrap(),
            url.join("?").unwrap(),
            url.join("#").unwrap(),
        ] {
            assert!(matches!(
                ControlClient::validate_url(&invalid),
                Err(ControlError::InvalidUrl)
            ));
            assert!(matches!(
                ControlClient::connect(&invalid, &Trust::Platform, TEST_TIMEOUT).await,
                Err(ControlError::InvalidUrl)
            ));
        }
        let wrong_ca = include_bytes!("../../tests/data/websocket-cert.pem");
        let mut partial_bundle = CA_PEM.to_vec();
        partial_bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for trust in [
            Trust::ProvisionedPem(Vec::new()),
            Trust::ProvisionedPem(partial_bundle),
        ] {
            assert!(matches!(
                trust.validate(),
                Err(ControlError::InvalidTrustBundle)
            ));
            assert!(matches!(
                ControlClient::connect(&url, &trust, TEST_TIMEOUT).await,
                Err(ControlError::InvalidTrustBundle)
            ));
        }
        let cases = [(&url, wrong_ca.as_slice()), (&wrong_name, CA_PEM)];
        for (endpoint, _) in cases {
            upsert_tls_cache(endpoint.as_str(), TlsType::Rustls, true);
        }
        let prior = OVERWRITE_SETTINGS.write().unwrap().insert(
            OPTION_ALLOW_INSECURE_TLS_FALLBACK.to_owned(),
            "Y".to_owned(),
        );

        let result = time::timeout(TEST_TIMEOUT, async {
            for (endpoint, ca) in cases {
                let server = async {
                    let (tcp, _) = listener.accept().await.unwrap();
                    tls_acceptor().accept(tcp).await
                };
                let trust = Trust::ProvisionedPem(ca.to_vec());
                let (result, tls) = tokio::join!(
                    ControlClient::connect(endpoint, &trust, TEST_TIMEOUT),
                    server
                );
                assert!(matches!(result, Err(ControlError::Certificate(_))));
                assert!(tls.is_err());
            }
        })
        .await;
        let mut settings = OVERWRITE_SETTINGS.write().unwrap();
        match prior {
            Some(value) => {
                settings.insert(OPTION_ALLOW_INSECURE_TLS_FALLBACK.to_owned(), value);
            }
            None => {
                settings.remove(OPTION_ALLOW_INSECURE_TLS_FALLBACK);
            }
        }
        result.unwrap();
    }

    #[tokio::test]
    async fn strict_wss_rejects_text_and_oversized_frames_and_messages() {
        let continuation = Message::Frame(Frame::message(
            vec![0; 1],
            OpCode::Data(Data::Continue),
            true,
        ));
        let first_fragment = Message::Frame(Frame::message(
            vec![0; MESSAGE_LIMIT],
            OpCode::Data(Data::Binary),
            false,
        ));
        let cases = [
            vec![Message::text("unexpected text")],
            vec![Message::binary(vec![0; MESSAGE_LIMIT + 1])],
            vec![first_fragment, continuation],
        ];
        time::timeout(TEST_TIMEOUT, async {
            for (idx, frames) in IntoIterator::into_iter(cases).enumerate() {
                let (listener, url) = listen().await;
                let client = async {
                    let trust = Trust::ProvisionedPem(CA_PEM.to_vec());
                    let mut client = ControlClient::connect(&url, &trust, TEST_TIMEOUT)
                        .await
                        .unwrap();
                    let result = client.recv().await;
                    if idx == 0 {
                        assert!(matches!(result, Err(ControlError::ExpectedBinary)));
                    } else {
                        assert!(matches!(result, Err(ControlError::MessageTooLarge)));
                    }
                };
                let server = async {
                    let mut ws = accept(&listener).await;
                    for frame in frames {
                        ws.send(frame).await.unwrap();
                    }
                };
                tokio::join!(client, server);
            }
        })
        .await
        .unwrap();
    }

    // The loopback certificate covers 127.0.0.1 and is signed by the local test CA.
    const CA_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBZTCCAQqgAwIBAgIBAjAKBggqhkjOPQQDAjAoMSYwJAYDVQQDDB1UcmFuc3Bv
cnQgVjEgbG9vcGJhY2sgdGVzdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEw
MTAwMDAwMFowKDEmMCQGA1UEAwwdVHJhbnNwb3J0IFYxIGxvb3BiYWNrIHRlc3Qg
Q0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ4+WthnoDl8ARbiMZGkS4Hycdk
W6PK90+WVxMb5mnrd5gQ+E+9ekWahvfAj/EFJY4PUoqahO2GxmfHM6fzxHtKoyMw
ITAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNJ
ADBGAiEAo7rtjRYpMJu8tP2uEcuMwjr6krD+7RnpBZ0894aBEdACIQC8LtaJ+Sis
0gbyVUU1yLgce3pDJlYQOTfSs7DWEeBoug==
-----END CERTIFICATE-----
"#;
    const LEAF_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBgzCCASqgAwIBAgIBAzAKBggqhkjOPQQDAjAoMSYwJAYDVQQDDB1UcmFuc3Bv
cnQgVjEgbG9vcGJhY2sgdGVzdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEw
MTAwMDAwMFowJTEjMCEGA1UEAwwaVHJhbnNwb3J0IFYxIGxvb3BiYWNrIHRlc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARmtpOLGnG/PTpE9HTlx6CXXOu3JSOU
xFHfrDwco7yMR8AR8RG734L9u/33n9BXZ49tTpC+c5lVymY5Sg0Woai4o0YwRDAM
BgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD
ATAPBgNVHREECDAGhwR/AAABMAoGCCqGSM49BAMCA0cAMEQCIFFlQyInbCkvCR2D
ykotexg5PjUURSSTeiOD5f3obWZCAiB+ZLbEzuHZL/onQK2y4pIptDisHzx/XJVI
IXR45OujNQ==
-----END CERTIFICATE-----
"#;
    const LEAF_KEY_PEM: &[u8] = br#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMFW5utvjqVyXYmdm
+4eJ9EzotC44xRBUU49+SvvDiv6hRANCAARmtpOLGnG/PTpE9HTlx6CXXOu3JSOU
xFHfrDwco7yMR8AR8RG734L9u/33n9BXZ49tTpC+c5lVymY5Sg0Woai4
-----END PRIVATE KEY-----
"#;
}
