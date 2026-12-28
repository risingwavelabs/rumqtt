use super::framed::Network;
use super::mqttbytes::{v5::*, QoS};
use super::{Incoming, MqttOptions, MqttState, Outgoing, Request, StateError, Transport};
use crate::eventloop::socket_connect;
use crate::framed::AsyncReadWrite;

use flume::{bounded, Receiver, Sender};
use tokio::select;
use tokio::time::{self, error::Elapsed, Instant, Sleep};

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use super::mqttbytes::v5::ConnectReturnCode;

#[cfg(any(feature = "use-rustls-no-provider", feature = "use-native-tls"))]
use crate::tls;

#[cfg(unix)]
use {std::path::Path, tokio::net::UnixStream};

#[cfg(feature = "websocket")]
use {
    crate::websockets::{split_url, validate_response_headers, UrlError},
    async_tungstenite::tungstenite::client::IntoClientRequest,
    ws_stream_tungstenite::WsStream,
};

#[cfg(feature = "proxy")]
use crate::proxy::ProxyError;

/// Critical errors during eventloop polling
#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("Mqtt state: {0}")]
    MqttState(#[from] StateError),
    #[error("Timeout")]
    Timeout(#[from] Elapsed),
    #[cfg(feature = "websocket")]
    #[error("Websocket: {0}")]
    Websocket(#[from] async_tungstenite::tungstenite::error::Error),
    #[cfg(feature = "websocket")]
    #[error("Websocket Connect: {0}")]
    WsConnect(#[from] http::Error),
    #[cfg(any(feature = "use-rustls-no-provider", feature = "use-native-tls"))]
    #[error("TLS: {0}")]
    Tls(#[from] tls::Error),
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("Connection refused, return code: `{0:?}`")]
    ConnectionRefused(ConnectReturnCode),
    #[error("Expected ConnAck packet, received: {0:?}")]
    NotConnAck(Box<Packet>),
    #[error("Requests done")]
    RequestsDone,
    #[cfg(feature = "websocket")]
    #[error("Invalid Url: {0}")]
    InvalidUrl(#[from] UrlError),
    #[cfg(feature = "proxy")]
    #[error("Proxy Connect: {0}")]
    Proxy(#[from] ProxyError),
    #[cfg(feature = "websocket")]
    #[error("Websocket response validation error: ")]
    ResponseValidation(#[from] crate::websockets::ValidationError),
}

/// Eventloop with all the state of a connection
pub struct EventLoop {
    /// Options of the current mqtt connection
    pub options: MqttOptions,
    /// Current state of the connection
    pub state: MqttState,
    /// Request stream
    requests_rx: Receiver<Request>,
    /// Requests handle to send requests
    pub(crate) requests_tx: Sender<Request>,
    /// Pending packets from last session
    pub pending: VecDeque<Request>,
    /// Network connection to the broker
    network: Option<Network>,
    /// Keep alive time
    keepalive_timeout: Option<Pin<Box<Sleep>>>,
}

/// Events which can be yielded by the event loop
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Incoming(Incoming),
    Outgoing(Outgoing),
}

impl EventLoop {
    /// New MQTT `EventLoop`
    ///
    /// When connection encounters critical errors (like auth failure), user has a choice to
    /// access and update `options`, `state` and `requests`.
    pub fn new(options: MqttOptions, cap: usize) -> EventLoop {
        let (requests_tx, requests_rx) = bounded(cap);
        let pending = VecDeque::new();
        let inflight_limit = options.outgoing_inflight_upper_limit.unwrap_or(u16::MAX);
        let manual_acks = options.manual_acks;

        EventLoop {
            options,
            state: MqttState::new(inflight_limit, manual_acks),
            requests_tx,
            requests_rx,
            pending,
            network: None,
            keepalive_timeout: None,
        }
    }

    /// Last session might contain packets which aren't acked. MQTT says these packets should be
    /// republished in the next session. Move pending messages from state to eventloop, drops the
    /// underlying network connection and clears the keepalive timeout if any.
    ///
    /// > NOTE: Use only when EventLoop is blocked on network and unable to immediately handle disconnect.
    /// > Also, while this helps prevent data loss, the pending list length should be managed properly.
    /// > For this reason we recommend setting [`AsycClient`](super::AsyncClient)'s channel capacity to `0`.
    pub fn clean(&mut self) {
        self.network = None;
        self.keepalive_timeout = None;

        // unacked requests are older than the pending ones, which weren't sent on this connection
        let mut pending = VecDeque::from(self.state.clean());
        pending.append(&mut self.pending);
        self.pending = pending;

        // drain requests from channel which weren't yet received
        self.pending.extend(self.requests_rx.drain());
        // Wait for publish retransmission, else the broker could be confused by an unexpected ack
        self.pending
            .retain(|request| !matches!(request, Request::PubAck(_)));
    }

    /// Yields Next notification or outgoing request and periodically pings
    /// the broker. Continuing to poll will reconnect to the broker if there is
    /// a disconnection. An error about a publish that must not be sent, e.g. because it is too large
    /// for the broker, doesn't close the connection. The publish is dropped.
    /// **NOTE** Don't block this while iterating
    pub async fn poll(&mut self) -> Result<Event, ConnectionError> {
        if self.network.is_none() {
            let (network, connack) = time::timeout(
                Duration::from_secs(self.options.connection_timeout()),
                connect(&mut self.options),
            )
            .await??;
            // Last session might contain packets which aren't acked. If it's a new session, clear the pending packets.
            if !connack.session_present {
                self.pending.clear();
            }
            self.network = Some(network);

            if self.keepalive_timeout.is_none() {
                self.keepalive_timeout = Some(Box::pin(time::sleep(self.options.keep_alive)));
            }

            self.state
                .handle_incoming_packet(Incoming::ConnAck(connack))?;
        }

        match self.select().await {
            Ok(result) => result,
            Err(e) => {
                // MQTT requires that packets pending acknowledgement should be republished on session resume.
                // Move pending messages from state to eventloop.
                self.clean();
                Err(e)
            }
        }
    }

    /// Select on network and requests and generate keepalive pings when necessary. The inner error
    /// is about a request that must not be sent, which doesn't affect the connection.
    async fn select(&mut self) -> Result<Result<Event, ConnectionError>, ConnectionError> {
        let network = self.network.as_mut().unwrap();
        // let await_acks = self.state.await_acks;

        let window_open = self.state.inflight() < self.state.max_outgoing_inflight;
        // QoS 1, 2 publishes from the previous connection wait for the window like new requests.
        // Other packets, like PUBREL or SUBSCRIBE, don't need it.
        let can_send = self.state.has_free_pkid()
            && match self.pending.front() {
                Some(Request::Publish(publish)) if publish.qos != QoS::AtMostOnce => window_open,
                Some(_) => true,
                None => window_open,
            };

        // Read buffered events from previous polls before calling a new poll
        if let Some(event) = self.state.events.pop_front() {
            return Ok(Ok(event));
        }

        // this loop is necessary since self.incoming.pop_front() might return None. In that case,
        // instead of returning a None event, we try again.
        select! {
            // Handles pending and new requests.
            // If available, prioritises pending requests from previous session.
            // Else, pulls next request from user requests channel.
            //
            // The branch is disabled while the next request has to wait for the broker's window. The
            // window counts publishes until their last ack. Packet ids don't depend on it, so the
            // broker can ack in any order.
            o = Self::next_request(
                &mut self.pending,
                &self.requests_rx,
                self.options.pending_throttle
            ), if can_send => {
                o?;
                // Finish the write of a cancelled `poll` first. After that, `write` doesn't wait, so
                // the request can't get lost between leaving `pending` and being written
                network.flush().await?;
                let request = self.pending.pop_front().unwrap();
                match self.state.handle_outgoing_packet(request) {
                    Ok(Some(outgoing)) => network.write(outgoing).await?,
                    Ok(None) => {}
                    Err(e) => return Ok(Err(e.into())),
                }
                network.flush().await?;
                Ok(Ok(self.state.events.pop_front().unwrap()))
            },
            // Pull a bunch of packets from network, reply in bunch and yield the first item
            o = network.readb(&mut self.state) => {
                o?;
                // flush all the acks and return first incoming packet
                network.flush().await?;
                Ok(Ok(self.state.events.pop_front().unwrap()))
            },
            // We generate pings irrespective of network activity. This keeps the ping logic
            // simple. We can change this behavior in future if necessary (to prevent extra pings)
            _ = self.keepalive_timeout.as_mut().unwrap() => {
                let timeout = self.keepalive_timeout.as_mut().unwrap();
                timeout.as_mut().reset(Instant::now() + self.options.keep_alive);

                if let Some(outgoing) = self.state.handle_outgoing_packet(Request::PingReq)? {
                    network.write(outgoing).await?;
                }
                network.flush().await?;
                Ok(Ok(self.state.events.pop_front().unwrap()))
            }
        }
    }

    /// Waits until the next request is at the front of `pending`
    async fn next_request(
        pending: &mut VecDeque<Request>,
        rx: &Receiver<Request>,
        pending_throttle: Duration,
    ) -> Result<(), ConnectionError> {
        if pending.is_empty() {
            let request = rx.recv_async().await;
            pending.push_back(request.map_err(|_| ConnectionError::RequestsDone)?);
        } else {
            time::sleep(pending_throttle).await;
        }
        Ok(())
    }
}

/// This stream internally processes requests from the request stream provided to the eventloop
/// while also consuming byte stream from the network and yielding mqtt packets as the output of
/// the stream.
/// This function (for convenience) includes internal delays for users to perform internal sleeps
/// between re-connections so that cancel semantics can be used during this sleep
async fn connect(options: &mut MqttOptions) -> Result<(Network, ConnAck), ConnectionError> {
    // connect to the broker
    let mut network = network_connect(options).await?;

    // make MQTT connection request (which internally awaits for ack)
    let connack = mqtt_connect(options, &mut network).await?;

    Ok((network, connack))
}

async fn network_connect(options: &MqttOptions) -> Result<Network, ConnectionError> {
    let mut max_incoming_pkt_size = Some(options.default_max_incoming_size);

    // Override default value if max_packet_size is set on `connect_properties`
    if let Some(connect_props) = &options.connect_properties {
        if let Some(max_size) = connect_props.max_packet_size {
            max_incoming_pkt_size = Some(max_size);
        }
    }

    // Process Unix files early, as proxy is not supported for them.
    #[cfg(unix)]
    if matches!(options.transport(), Transport::Unix) {
        let file = options.broker_addr.as_str();
        let socket = UnixStream::connect(Path::new(file)).await?;
        let network = Network::new(socket, max_incoming_pkt_size);
        return Ok(network);
    }

    // For websockets domain and port are taken directly from `broker_addr` (which is a url).
    let (domain, port) = match options.transport() {
        #[cfg(feature = "websocket")]
        Transport::Ws => split_url(&options.broker_addr)?,
        #[cfg(all(feature = "use-rustls-no-provider", feature = "websocket"))]
        Transport::Wss(_) => split_url(&options.broker_addr)?,
        _ => options.broker_address(),
    };

    let tcp_stream: Box<dyn AsyncReadWrite> = {
        #[cfg(feature = "proxy")]
        match options.proxy() {
            Some(proxy) => {
                proxy
                    .connect(&domain, port, options.network_options())
                    .await?
            }
            None => {
                let addr = format!("{domain}:{port}");
                let tcp = socket_connect(addr, options.network_options()).await?;
                Box::new(tcp)
            }
        }
        #[cfg(not(feature = "proxy"))]
        {
            let addr = format!("{domain}:{port}");
            let tcp = socket_connect(addr, options.network_options()).await?;
            Box::new(tcp)
        }
    };

    let network = match options.transport() {
        Transport::Tcp => Network::new(tcp_stream, max_incoming_pkt_size),
        #[cfg(any(feature = "use-native-tls", feature = "use-rustls-no-provider"))]
        Transport::Tls(tls_config) => {
            let socket =
                tls::tls_connect(&options.broker_addr, options.port, &tls_config, tcp_stream)
                    .await?;
            Network::new(socket, max_incoming_pkt_size)
        }
        #[cfg(unix)]
        Transport::Unix => unreachable!(),
        #[cfg(feature = "websocket")]
        Transport::Ws => {
            let mut request = options.broker_addr.as_str().into_client_request()?;
            request
                .headers_mut()
                .insert("Sec-WebSocket-Protocol", "mqtt".parse().unwrap());

            if let Some(request_modifier) = options.request_modifier() {
                request = request_modifier(request).await;
            }

            let (socket, response) =
                async_tungstenite::tokio::client_async(request, tcp_stream).await?;
            validate_response_headers(response)?;

            Network::new(WsStream::new(socket), max_incoming_pkt_size)
        }
        #[cfg(all(feature = "use-rustls-no-provider", feature = "websocket"))]
        Transport::Wss(tls_config) => {
            let mut request = options.broker_addr.as_str().into_client_request()?;
            request
                .headers_mut()
                .insert("Sec-WebSocket-Protocol", "mqtt".parse().unwrap());

            if let Some(request_modifier) = options.request_modifier() {
                request = request_modifier(request).await;
            }

            let connector = tls::rustls_connector(&tls_config).await?;

            let (socket, response) = async_tungstenite::tokio::client_async_tls_with_connector(
                request,
                tcp_stream,
                Some(connector),
            )
            .await?;
            validate_response_headers(response)?;

            Network::new(WsStream::new(socket), max_incoming_pkt_size)
        }
    };

    Ok(network)
}

async fn mqtt_connect(
    options: &mut MqttOptions,
    network: &mut Network,
) -> Result<ConnAck, ConnectionError> {
    let packet = Packet::Connect(
        Connect {
            client_id: options.client_id(),
            keep_alive: options.keep_alive().as_secs() as u16,
            clean_start: options.clean_start(),
            properties: options.connect_properties(),
        },
        options.last_will(),
        options.credentials(),
    );

    // send mqtt connect packet
    network.write(packet).await?;
    network.flush().await?;

    // validate connack
    match network.read().await? {
        Incoming::ConnAck(connack) if connack.code == ConnectReturnCode::Success => {
            if let Some(props) = &connack.properties {
                if let Some(keep_alive) = props.server_keep_alive {
                    options.keep_alive = Duration::from_secs(keep_alive as u64);
                }
                network.set_max_outgoing_size(props.max_packet_size);

                // Override local session_expiry_interval value if set by server.
                if props.session_expiry_interval.is_some() {
                    options.set_session_expiry_interval(props.session_expiry_interval);
                }
            }
            Ok(connack)
        }
        Incoming::ConnAck(connack) => Err(ConnectionError::ConnectionRefused(connack.code)),
        packet => Err(ConnectionError::NotConnAck(Box::new(packet))),
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use bytes::BytesMut;
    use tokio::net::TcpListener;

    fn publish(i: u8) -> Request {
        publish_with(QoS::AtLeastOnce, vec![i])
    }

    fn publish_with(qos: QoS, payload: Vec<u8>) -> Request {
        Request::Publish(Publish::new("hello/world", qos, payload, None))
    }

    #[test]
    fn clean_keeps_the_send_order() {
        let mut eventloop = EventLoop::new(MqttOptions::new("test", "127.0.0.1", 1883), 10);
        // Two unacked publishes, with packet ids 65535 and 1, and one that wasn't sent yet
        eventloop.state.last_pkid = u16::MAX - 1;
        eventloop.state.handle_outgoing_packet(publish(0)).unwrap();
        eventloop.state.handle_outgoing_packet(publish(1)).unwrap();
        eventloop.pending.push_back(publish(2));
        // An ack of a received publish doesn't belong to the next connection
        eventloop
            .pending
            .push_back(Request::PubAck(PubAck::new(1, None)));

        eventloop.clean();

        let payloads: Vec<u8> = eventloop
            .pending
            .iter()
            .map(|request| match request {
                Request::Publish(publish) => publish.payload[0],
                request => panic!("Unexpected request: {request:?}"),
            })
            .collect();
        assert_eq!(payloads, [0, 1, 2]);
    }

    /// Starts a client with queued requests. Returns the listener of its broker and its errors.
    async fn start_client(requests: Vec<Request>) -> (TcpListener, Receiver<ConnectionError>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut options = MqttOptions::new("test", "127.0.0.1", port);
        options.set_clean_start(false);
        let mut eventloop = EventLoop::new(options, requests.len());
        for request in requests {
            eventloop.requests_tx.try_send(request).unwrap();
        }

        let (errors_tx, errors) = bounded(10);
        tokio::spawn(async move {
            loop {
                if let Err(e) = eventloop.poll().await {
                    let _ = errors_tx.try_send(e);
                }
            }
        });
        (listener, errors)
    }

    /// Accepts the client's next connection, with a Maximum Packet Size of 100.
    async fn accept(listener: &TcpListener, session_present: bool, receive_max: u8) -> Network {
        let (stream, _) = listener.accept().await.unwrap();
        let mut network = Network::new(stream, None);
        assert!(matches!(network.read().await, Ok(Packet::Connect(..))));

        let mut connack = BytesMut::from(&[0x20, 11, session_present as u8, 0, 8][..]);
        connack.extend_from_slice(&[0x21, 0, receive_max]);
        connack.extend_from_slice(&[0x27, 0, 0, 0, 100]);
        let connack = Packet::read(&mut connack, None).unwrap();
        network.write(connack).await.unwrap();
        network.flush().await.unwrap();
        network
    }

    /// Returns the next publish, which must have the given payload.
    async fn expect_publish(network: &mut Network, payload: u8) -> Publish {
        let packet = time::timeout(Duration::from_secs(5), network.read())
            .await
            .expect("client stopped publishing");
        match packet.unwrap() {
            Packet::Publish(publish) => {
                assert_eq!(publish.payload[0], payload);
                publish
            }
            packet => panic!("Expected a publish, got {packet:?}"),
        }
    }

    async fn send(network: &mut Network, packet: Packet) {
        network.write(packet).await.unwrap();
        network.flush().await.unwrap();
    }

    async fn ack(network: &mut Network, publish: Publish) {
        send(network, Packet::PubAck(PubAck::new(publish.pkid, None))).await;
    }

    #[tokio::test]
    async fn publishes_are_not_lost_when_poll_is_cancelled() {
        let mut eventloop = EventLoop::new(MqttOptions::new("test", "127.0.0.1", 1883), 10);
        for i in 0..3 {
            let payload = vec![i; 10_000];
            eventloop
                .pending
                .push_back(publish_with(QoS::AtLeastOnce, payload));
        }
        // The broker doesn't read yet, so the writes have to wait
        let (client, broker) = tokio::io::duplex(1000);
        eventloop.network = Some(Network::new(client, None));
        eventloop.keepalive_timeout = Some(Box::pin(time::sleep(Duration::from_secs(60))));
        for _ in 0..10 {
            let _ = time::timeout(Duration::from_millis(1), eventloop.poll()).await;
        }

        tokio::spawn(async move { while eventloop.poll().await.is_ok() {} });
        let mut network = Network::new(broker, None);
        for i in 0..3 {
            expect_publish(&mut network, i).await;
        }
    }

    #[tokio::test]
    async fn publish_that_is_too_large_does_not_block_the_others() {
        let large = publish_with(QoS::AtLeastOnce, vec![0; 100]);
        let (listener, errors) = start_client(vec![large, publish(1)]).await;

        let mut network = accept(&listener, false, 2).await;
        expect_publish(&mut network, 1).await;
        assert!(matches!(
            errors.try_recv(),
            Ok(ConnectionError::MqttState(
                StateError::OutgoingPacketTooLarge { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn qos2_flows_continue_when_the_session_resumes() {
        let requests = (0..3).map(|i| publish_with(QoS::ExactlyOnce, vec![i]));
        let (listener, _) = start_client(requests.collect()).await;

        let mut network = accept(&listener, false, 3).await;
        let mut pkids = vec![];
        for i in 0..3 {
            pkids.push(expect_publish(&mut network, i).await.pkid);
        }
        for pkid in &pkids[..2] {
            send(&mut network, Packet::PubRec(PubRec::new(*pkid, None))).await;
            assert!(matches!(network.read().await, Ok(Packet::PubRel(p)) if p.pkid == *pkid));
        }
        drop(network);

        // The window is smaller now, but releases don't wait for it
        let mut network = accept(&listener, true, 1).await;
        for pkid in &pkids[..2] {
            assert!(matches!(network.read().await, Ok(Packet::PubRel(p)) if p.pkid == *pkid));
        }
        for pkid in &pkids[..2] {
            send(&mut network, Packet::PubComp(PubComp::new(*pkid, None))).await;
        }
        assert_eq!(expect_publish(&mut network, 2).await.pkid, pkids[2]);
    }

    #[tokio::test]
    async fn window_and_order_hold_across_a_reconnect() {
        let filter = Filter::new("hello/world", QoS::AtLeastOnce);
        let subscribe = Request::Subscribe(Subscribe::new(filter, None));
        let requests = (0..6).map(publish).chain([subscribe]);
        let (listener, _) = start_client(requests.collect()).await;

        // An ack makes room for the next publish, even while an older one is unacked
        let mut network = accept(&listener, false, 2).await;
        expect_publish(&mut network, 0).await;
        let acked = expect_publish(&mut network, 1).await;
        ack(&mut network, acked).await;
        expect_publish(&mut network, 2).await;
        drop(network);

        // When the session resumes, unacked publishes come first and all of them wait for the window
        let mut network = accept(&listener, true, 2).await;
        let mut unacked = expect_publish(&mut network, 0).await;
        assert!(unacked.dup);
        for (i, is_resent) in [(2, true), (3, false), (4, false), (5, false)] {
            let next = expect_publish(&mut network, i).await;
            assert_eq!(next.dup, is_resent);
            if i < 5 {
                let packet = time::timeout(Duration::from_millis(100), network.read()).await;
                assert!(packet.is_err(), "Expected no packet, got {packet:?}");
                ack(&mut network, unacked).await;
            }
            unacked = next;
        }
        // The window is still full, but only publishes wait for it
        assert!(matches!(network.read().await, Ok(Packet::Subscribe(_))));
    }
}
