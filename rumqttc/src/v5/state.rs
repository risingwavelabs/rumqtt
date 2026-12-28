use super::mqttbytes::v5::{
    ConnAck, ConnectReturnCode, Disconnect, DisconnectReasonCode, Packet, PingReq, PubAck,
    PubAckReason, PubComp, PubCompReason, PubRec, PubRecReason, PubRel, PubRelReason, Publish,
    PublishProperties, SubAck, Subscribe, SubscribeReasonCode, UnsubAck, UnsubAckReason,
    Unsubscribe,
};
use super::mqttbytes::{self, Error as MqttError, QoS};

use super::{Event, Incoming, Outgoing, Request};

use bytes::Bytes;
use fixedbitset::FixedBitSet;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::{io, time::Instant};

/// Errors during state handling
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Io Error while state is passed to network
    #[error("Io error: {0:?}")]
    Io(#[from] io::Error),
    #[error("Conversion error {0:?}")]
    Coversion(#[from] core::num::TryFromIntError),
    /// Invalid state for a given operation
    #[error("Invalid state for a given operation")]
    InvalidState,
    /// Received a packet (ack) which isn't asked for
    #[error("Received unsolicited ack pkid: {0}")]
    Unsolicited(u16),
    /// Last pingreq isn't acked
    #[error("Last pingreq isn't acked")]
    AwaitPingResp,
    /// Received a wrong packet while waiting for another packet
    #[error("Received a wrong packet while waiting for another packet")]
    WrongPacket,
    #[error("Timeout while waiting to resolve collision")]
    CollisionTimeout,
    #[error("A Subscribe packet must contain atleast one filter")]
    EmptySubscription,
    #[error("Mqtt serialization/deserialization error: {0}")]
    Deserialization(MqttError),
    #[error(
        "Cannot use topic alias '{alias:?}'. It's greater than the broker's maximum of '{max:?}'."
    )]
    InvalidAlias { alias: u16, max: u16 },
    #[error("Cannot publish with QoS {qos:?}. The broker's maximum is QoS {max}")]
    QoSNotSupported { qos: QoS, max: u8 },
    #[error("Cannot publish a retained message. The broker doesn't support them")]
    RetainNotSupported,
    #[error("Cannot send packet of size '{pkt_size:?}'. It's greater than the broker's maximum packet size of: '{max:?}'")]
    OutgoingPacketTooLarge { pkt_size: u32, max: u32 },
    #[error("Cannot receive packet of size '{pkt_size:?}'. It's greater than the client's maximum packet size of: '{max:?}'")]
    IncomingPacketTooLarge { pkt_size: usize, max: usize },
    #[error("Server sent disconnect with reason `{reason_string:?}` and code '{reason_code:?}' ")]
    ServerDisconnect {
        reason_code: DisconnectReasonCode,
        reason_string: Option<String>,
    },
    #[error("Connection failed with reason '{reason:?}' ")]
    ConnFail { reason: ConnectReturnCode },
    #[error("Connection closed by peer abruptly")]
    ConnectionAborted,
}

impl From<mqttbytes::Error> for StateError {
    fn from(value: MqttError) -> Self {
        match value {
            MqttError::OutgoingPacketTooLarge { pkt_size, max } => {
                StateError::OutgoingPacketTooLarge { pkt_size, max }
            }
            e => StateError::Deserialization(e),
        }
    }
}

/// A QoS 1, 2 publish which waits for its last ack.
#[derive(Debug, Clone)]
pub(crate) struct Inflight {
    /// Position of its last packet in the send order. Packet ids don't tell the order once they wrap.
    position: u64,
    /// `None` after PUBREC, when only the packet id is left to release. Boxed, because removing an
    /// entry shifts the rest of its B-tree node.
    publish: Option<Box<Publish>>,
}

/// Largest packet the protocol allows: packet type, 4 bytes of remaining length and what it counts
const MAX_PACKET_SIZE: u32 = 1 + 4 + 268_435_455;

/// Whether MQTT allows this string: at most 65535 bytes, and no null character
fn is_valid_string(string: &[u8]) -> bool {
    string.len() <= u16::MAX as usize && !string.contains(&0)
}

/// Whether MQTT allows this topic name, which also can't be empty or contain wildcards
fn is_valid_topic(topic: &[u8]) -> bool {
    !topic.is_empty() && is_valid_string(topic) && !topic.iter().any(|b| b"+#".contains(b))
}

/// Checks the properties of a publish, except for the topic alias, which depends on the connection
fn check_properties(props: &PublishProperties) -> Result<(), MqttError> {
    // Only the broker sends Subscription Identifiers (property 11)
    if !props.subscription_identifiers.is_empty() {
        return Err(MqttError::InvalidPropertyType(11));
    }
    if matches!(&props.response_topic, Some(topic) if !is_valid_topic(topic.as_bytes())) {
        return Err(MqttError::InvalidTopic);
    }

    let user_properties = props.user_properties.iter().flat_map(|(k, v)| [k, v]);
    let mut strings = user_properties.chain(&props.content_type);
    let data_len = props.correlation_data.as_ref().map_or(0, Bytes::len);
    if !strings.all(|string| is_valid_string(string.as_bytes()))
        || data_len > u16::MAX as usize
        || props.payload_format_indicator > Some(1)
    {
        return Err(MqttError::MalformedPacket);
    }
    Ok(())
}

/// State of the mqtt connection.
// Design: Methods will just modify the state of the object without doing any network operations
// Design: Inflight publishes are looked up by packet id, so bad acks or out of order acks aren't
// O(n) causing cpu spikes
#[derive(Debug, Clone)]
pub struct MqttState {
    /// Status of last ping
    pub await_pingresp: bool,
    /// Last incoming packet time
    last_incoming: Instant,
    /// Last outgoing packet time
    last_outgoing: Instant,
    /// Packet id of the last outgoing packet
    pub(crate) last_pkid: u16,
    /// Outgoing QoS 1, 2 publishes which wait for their last ack, keyed by packet id. A map, so
    /// memory follows the publishes in flight rather than the inflight limit.
    pub(crate) outgoing: BTreeMap<u16, Inflight>,
    /// Packet ids of SUBSCRIBE and UNSUBSCRIBE packets which wait for their ack
    subscribing: BTreeSet<u16>,
    /// Position of the next PUBLISH or PUBREL in the send order
    next_position: u64,
    /// Packet ids on incoming QoS 2 publishes
    pub(crate) incoming_pub: FixedBitSet,
    /// Buffered incoming packets
    pub events: VecDeque<Event>,
    /// Indicates if acknowledgements should be send immediately
    pub manual_acks: bool,
    /// Map of alias_id->topic
    topic_alises: HashMap<u16, Bytes>,
    /// Topics that the application gave to the topic aliases of its publishes
    outgoing_aliases: HashMap<u16, Bytes>,
    /// Topics that the broker knows for these aliases on this connection
    broker_aliases: HashMap<u16, Bytes>,
    /// `topic_alias_maximum` RECEIVED via connack packet
    pub broker_topic_alias_max: u16,
    /// `maximum_packet_size` RECEIVED via connack packet
    broker_max_packet_size: Option<u32>,
    /// `maximum_qos` RECEIVED via connack packet
    broker_max_qos: u8,
    /// `retain_available` RECEIVED via connack packet
    broker_retain_available: bool,
    /// Maximum number of allowed inflight QoS1 & QoS2 requests
    pub(crate) max_outgoing_inflight: u16,
    /// Upper limit on the maximum number of allowed inflight QoS1 & QoS2 requests
    max_outgoing_inflight_upper_limit: u16,
}

impl MqttState {
    /// Creates new mqtt state. Same state should be used during a
    /// connection for persistent sessions while new state should
    /// instantiated for clean sessions
    pub fn new(max_inflight: u16, manual_acks: bool) -> Self {
        MqttState {
            await_pingresp: false,
            last_incoming: Instant::now(),
            last_outgoing: Instant::now(),
            last_pkid: 0,
            outgoing: BTreeMap::new(),
            subscribing: BTreeSet::new(),
            next_position: 0,
            incoming_pub: FixedBitSet::with_capacity(u16::MAX as usize + 1),
            // TODO: Optimize these sizes later
            events: VecDeque::with_capacity(100),
            manual_acks,
            topic_alises: HashMap::new(),
            outgoing_aliases: HashMap::new(),
            broker_aliases: HashMap::new(),
            // Set via CONNACK
            broker_topic_alias_max: 0,
            broker_max_packet_size: None,
            broker_max_qos: 2,
            broker_retain_available: true,
            max_outgoing_inflight: max_inflight,
            max_outgoing_inflight_upper_limit: max_inflight,
        }
    }

    /// Returns inflight outgoing packets and clears internal queues
    pub fn clean(&mut self) -> Vec<Request> {
        let mut pending = Vec::with_capacity(100);
        // PUBRELs and publishes are resent in the order they were sent. PUBRELs come first, so that
        // they stay ahead of the ones which follow from the resent publishes
        let mut inflight: Vec<_> = std::mem::take(&mut self.outgoing).into_iter().collect();
        inflight.sort_unstable_by_key(|(_, i)| (i.publish.is_some(), i.position));
        pending.extend(inflight.into_iter().map(|(pkid, i)| match i.publish {
            Some(mut publish) => {
                publish.dup = true;
                Request::Publish(*publish)
            }
            None => Request::PubRel(PubRel::new(pkid, None)),
        }));
        self.subscribing.clear();

        // remove packed ids of incoming qos2 publishes
        self.incoming_pub.clear();

        self.await_pingresp = false;
        pending
    }

    /// Number of outgoing inflight publishes
    pub fn inflight(&self) -> u16 {
        self.outgoing.len() as u16
    }

    /// Consolidates handling of all outgoing mqtt packet logic. Returns a packet which should
    /// be put on to the network by the eventloop
    pub fn handle_outgoing_packet(
        &mut self,
        request: Request,
    ) -> Result<Option<Packet>, StateError> {
        let packet = match request {
            Request::Publish(publish) => self.outgoing_publish(publish)?,
            Request::PubRel(pubrel) => self.outgoing_pubrel(pubrel)?,
            Request::Subscribe(subscribe) => self.outgoing_subscribe(subscribe)?,
            Request::Unsubscribe(unsubscribe) => self.outgoing_unsubscribe(unsubscribe)?,
            Request::PingReq => self.outgoing_ping()?,
            Request::Disconnect => {
                self.outgoing_disconnect(DisconnectReasonCode::NormalDisconnection)?
            }
            Request::PubAck(puback) => self.outgoing_puback(puback)?,
            Request::PubRec(pubrec) => self.outgoing_pubrec(pubrec)?,
            _ => unimplemented!(),
        };

        self.last_outgoing = Instant::now();
        Ok(packet)
    }

    /// Consolidates handling of all incoming mqtt packets. Returns a `Notification` which for the
    /// user to consume and `Packet` which for the eventloop to put on the network
    /// E.g For incoming QoS1 publish packet, this method returns (Publish, Puback). Publish packet will
    /// be forwarded to user and Pubck packet will be written to network
    pub fn handle_incoming_packet(
        &mut self,
        mut packet: Incoming,
    ) -> Result<Option<Packet>, StateError> {
        self.events.push_back(Event::Incoming(packet.to_owned()));

        let outgoing = match &mut packet {
            Incoming::PingResp(_) => self.handle_incoming_pingresp()?,
            Incoming::Publish(publish) => self.handle_incoming_publish(publish)?,
            Incoming::SubAck(suback) => self.handle_incoming_suback(suback)?,
            Incoming::UnsubAck(unsuback) => self.handle_incoming_unsuback(unsuback)?,
            Incoming::PubAck(puback) => self.handle_incoming_puback(puback)?,
            Incoming::PubRec(pubrec) => self.handle_incoming_pubrec(pubrec)?,
            Incoming::PubRel(pubrel) => self.handle_incoming_pubrel(pubrel)?,
            Incoming::PubComp(pubcomp) => self.handle_incoming_pubcomp(pubcomp)?,
            Incoming::ConnAck(connack) => self.handle_incoming_connack(connack)?,
            Incoming::Disconnect(disconn) => self.handle_incoming_disconn(disconn)?,
            _ => {
                error!("Invalid incoming packet = {:?}", packet);
                return Err(StateError::WrongPacket);
            }
        };

        self.last_incoming = Instant::now();
        Ok(outgoing)
    }

    pub fn handle_protocol_error(&mut self) -> Result<Option<Packet>, StateError> {
        // send DISCONNECT packet with REASON_CODE 0x82
        self.outgoing_disconnect(DisconnectReasonCode::ProtocolError)
    }

    fn handle_incoming_suback(
        &mut self,
        suback: &mut SubAck,
    ) -> Result<Option<Packet>, StateError> {
        self.subscribing.remove(&suback.pkid);
        for reason in suback.return_codes.iter() {
            match reason {
                SubscribeReasonCode::Success(qos) => {
                    debug!("SubAck Pkid = {:?}, QoS = {:?}", suback.pkid, qos);
                }
                _ => {
                    warn!("SubAck Pkid = {:?}, Reason = {:?}", suback.pkid, reason);
                }
            }
        }
        Ok(None)
    }

    fn handle_incoming_unsuback(
        &mut self,
        unsuback: &mut UnsubAck,
    ) -> Result<Option<Packet>, StateError> {
        self.subscribing.remove(&unsuback.pkid);
        for reason in unsuback.reasons.iter() {
            if reason != &UnsubAckReason::Success {
                warn!("UnsubAck Pkid = {:?}, Reason = {:?}", unsuback.pkid, reason);
            }
        }
        Ok(None)
    }

    fn handle_incoming_connack(
        &mut self,
        connack: &mut ConnAck,
    ) -> Result<Option<Packet>, StateError> {
        if connack.code != ConnectReturnCode::Success {
            return Err(StateError::ConnFail {
                reason: connack.code,
            });
        }

        // Topic aliases end with the connection. Without the session, publishes that would have
        // given them another topic may be lost as well
        self.broker_aliases.clear();
        if !connack.session_present {
            self.outgoing_aliases.clear();
        }

        // The limits are those of this connection. A missing property has a default
        let props = connack.properties.as_ref();
        self.max_outgoing_inflight = props
            .and_then(|p| p.receive_max)
            .unwrap_or(u16::MAX)
            .min(self.max_outgoing_inflight_upper_limit);
        self.broker_topic_alias_max = props.and_then(|p| p.topic_alias_max).unwrap_or(0);
        self.broker_max_packet_size = props.and_then(|p| p.max_packet_size);
        self.broker_max_qos = props.and_then(|p| p.max_qos).unwrap_or(2);
        self.broker_retain_available = props.and_then(|p| p.retain_available) != Some(0);
        Ok(None)
    }

    fn handle_incoming_disconn(
        &mut self,
        disconn: &mut Disconnect,
    ) -> Result<Option<Packet>, StateError> {
        let reason_code = disconn.reason_code;
        let reason_string = if let Some(props) = &disconn.properties {
            props.reason_string.clone()
        } else {
            None
        };
        Err(StateError::ServerDisconnect {
            reason_code,
            reason_string,
        })
    }

    /// Results in a publish notification in all the QoS cases. Replys with an ack
    /// in case of QoS1 and Replys rec in case of QoS while also storing the message
    fn handle_incoming_publish(
        &mut self,
        publish: &mut Publish,
    ) -> Result<Option<Packet>, StateError> {
        let qos = publish.qos;

        let topic_alias = match &publish.properties {
            Some(props) => props.topic_alias,
            None => None,
        };

        if !publish.topic.is_empty() {
            if let Some(alias) = topic_alias {
                self.topic_alises.insert(alias, publish.topic.clone());
            }
        } else if let Some(alias) = topic_alias {
            if let Some(topic) = self.topic_alises.get(&alias) {
                topic.clone_into(&mut publish.topic);
            } else {
                self.handle_protocol_error()?;
            };
        }

        match qos {
            QoS::AtMostOnce => Ok(None),
            QoS::AtLeastOnce => {
                if !self.manual_acks {
                    let puback = PubAck::new(publish.pkid, None);
                    return self.outgoing_puback(puback);
                }
                Ok(None)
            }
            QoS::ExactlyOnce => {
                let pkid = publish.pkid;
                self.incoming_pub.insert(pkid as usize);

                if !self.manual_acks {
                    let pubrec = PubRec::new(pkid, None);
                    return self.outgoing_pubrec(pubrec);
                }
                Ok(None)
            }
        }
    }

    fn handle_incoming_puback(&mut self, puback: &PubAck) -> Result<Option<Packet>, StateError> {
        if !self.is_unacked(puback.pkid) {
            error!("Unsolicited puback packet: {:?}", puback.pkid);
            return Err(StateError::Unsolicited(puback.pkid));
        }
        self.outgoing.remove(&puback.pkid);

        if puback.reason != PubAckReason::Success
            && puback.reason != PubAckReason::NoMatchingSubscribers
        {
            warn!(
                "PubAck Pkid = {:?}, reason: {:?}",
                puback.pkid, puback.reason
            );
        }

        Ok(None)
    }

    fn handle_incoming_pubrec(&mut self, pubrec: &PubRec) -> Result<Option<Packet>, StateError> {
        if !self.is_unacked(pubrec.pkid) {
            error!("Unsolicited pubrec packet: {:?}", pubrec.pkid);
            return Err(StateError::Unsolicited(pubrec.pkid));
        }

        if pubrec.reason != PubRecReason::Success
            && pubrec.reason != PubRecReason::NoMatchingSubscribers
        {
            warn!(
                "PubRec Pkid = {:?}, reason: {:?}",
                pubrec.pkid, pubrec.reason
            );
            // PUBREL and PUBCOMP don't follow
            self.outgoing.remove(&pubrec.pkid);
            return Ok(None);
        }

        self.track(pubrec.pkid, None);
        let event = Event::Outgoing(Outgoing::PubRel(pubrec.pkid));
        self.events.push_back(event);

        Ok(Some(Packet::PubRel(PubRel::new(pubrec.pkid, None))))
    }

    fn handle_incoming_pubrel(&mut self, pubrel: &PubRel) -> Result<Option<Packet>, StateError> {
        if !self.incoming_pub.contains(pubrel.pkid as usize) {
            error!("Unsolicited pubrel packet: {:?}", pubrel.pkid);
            return Err(StateError::Unsolicited(pubrel.pkid));
        }
        self.incoming_pub.set(pubrel.pkid as usize, false);

        if pubrel.reason != PubRelReason::Success {
            warn!(
                "PubRel Pkid = {:?}, reason: {:?}",
                pubrel.pkid, pubrel.reason
            );
            return Ok(None);
        }

        let event = Event::Outgoing(Outgoing::PubComp(pubrel.pkid));
        self.events.push_back(event);

        Ok(Some(Packet::PubComp(PubComp::new(pubrel.pkid, None))))
    }

    fn handle_incoming_pubcomp(&mut self, pubcomp: &PubComp) -> Result<Option<Packet>, StateError> {
        if self.is_unacked(pubcomp.pkid) || self.outgoing.remove(&pubcomp.pkid).is_none() {
            error!("Unsolicited pubcomp packet: {:?}", pubcomp.pkid);
            return Err(StateError::Unsolicited(pubcomp.pkid));
        }

        if pubcomp.reason != PubCompReason::Success {
            warn!(
                "PubComp Pkid = {:?}, reason: {:?}",
                pubcomp.pkid, pubcomp.reason
            );
        }

        Ok(None)
    }

    /// Whether a publish with this packet id waits for its first ack.
    fn is_unacked(&self, pkid: u16) -> bool {
        matches!(
            self.outgoing.get(&pkid),
            Some(Inflight {
                publish: Some(_),
                ..
            })
        )
    }

    /// Tracks the PUBLISH, or the PUBREL if there is no publish, which is sent for this packet id.
    fn track(&mut self, pkid: u16, publish: Option<Box<Publish>>) {
        let position = self.next_position;
        self.next_position += 1;
        self.outgoing.insert(pkid, Inflight { position, publish });
    }

    fn handle_incoming_pingresp(&mut self) -> Result<Option<Packet>, StateError> {
        self.await_pingresp = false;
        Ok(None)
    }

    /// Checks what the protocol and the limits of the broker don't allow to send. This comes before
    /// the publish is tracked, as it would be resent, and fail, on every connection.
    fn check_publish(&self, publish: &Publish) -> Result<(), StateError> {
        let props = publish.properties.as_ref();
        let alias = props.and_then(|p| p.topic_alias);
        if let Some(alias) = alias {
            if alias == 0 || alias > self.broker_topic_alias_max {
                // We MUST NOT send a Topic Alias that is 0 or greater than the
                // broker's Topic Alias Maximum.
                return Err(StateError::InvalidAlias {
                    alias,
                    max: self.broker_topic_alias_max,
                });
            }
        }
        // Only an alias that the broker knows can stand in for the topic
        let has_alias = matches!(alias, Some(a) if self.broker_aliases.contains_key(&a));
        if !is_valid_topic(&publish.topic) && !(publish.topic.is_empty() && has_alias) {
            return Err(MqttError::InvalidTopic.into());
        }
        if publish.qos as u8 > self.broker_max_qos {
            return Err(StateError::QoSNotSupported {
                qos: publish.qos,
                max: self.broker_max_qos,
            });
        }
        if publish.retain && !self.broker_retain_available {
            return Err(StateError::RetainNotSupported);
        }
        if let Some(props) = props {
            check_properties(props)?;
        }

        let size = publish.size();
        let max = MAX_PACKET_SIZE.min(self.broker_max_packet_size.unwrap_or(MAX_PACKET_SIZE));
        if size > max as usize {
            return Err(StateError::OutgoingPacketTooLarge {
                pkt_size: size as u32,
                max,
            });
        }
        Ok(())
    }

    /// Adds next packet identifier to QoS 1 and 2 publish packets and returns
    /// it buy wrapping publish in packet
    fn outgoing_publish(&mut self, mut publish: Publish) -> Result<Option<Packet>, StateError> {
        let has_pkid = publish.qos != QoS::AtMostOnce;
        // A resent publish keeps its packet id if it is still free
        if has_pkid && (publish.pkid == 0 || self.is_pkid_in_use(publish.pkid)) {
            publish.pkid = self.next_pkid()?;
        }

        let alias = publish.properties.as_ref().and_then(|p| p.topic_alias);
        if let Some(alias) = alias {
            if !publish.topic.is_empty() {
                self.outgoing_aliases.insert(alias, publish.topic.clone());
            } else if self.outgoing_aliases.get(&alias) != self.broker_aliases.get(&alias) {
                // The broker needs the topic again after a reconnect or a rejected publish
                publish.topic = self.outgoing_aliases[&alias].clone();
            }
        }
        self.check_publish(&publish)?;
        if let Some(alias) = alias {
            let topic = self.outgoing_aliases[&alias].clone();
            self.broker_aliases.insert(alias, topic);
        }

        if has_pkid {
            let mut resend = publish.clone();
            if let (Some(alias), Some(props)) = (alias, &mut resend.properties) {
                // The alias may stand for another topic by then
                resend.topic = self.outgoing_aliases[&alias].clone();
                props.topic_alias = None;
            }
            self.track(publish.pkid, Some(Box::new(resend)));
        }

        debug!(
            "Publish. Topic = {}, Pkid = {:?}, Payload Size = {:?}",
            String::from_utf8(publish.topic.to_vec()).unwrap(),
            publish.pkid,
            publish.payload.len()
        );

        let pkid = publish.pkid;

        let event = Event::Outgoing(Outgoing::Publish(pkid));
        self.events.push_back(event);

        Ok(Some(Packet::Publish(publish)))
    }

    fn outgoing_pubrel(&mut self, pubrel: PubRel) -> Result<Option<Packet>, StateError> {
        let pubrel = self.save_pubrel(pubrel)?;

        debug!("Pubrel. Pkid = {}", pubrel.pkid);

        let event = Event::Outgoing(Outgoing::PubRel(pubrel.pkid));
        self.events.push_back(event);

        Ok(Some(Packet::PubRel(PubRel::new(pubrel.pkid, None))))
    }

    fn outgoing_puback(&mut self, puback: PubAck) -> Result<Option<Packet>, StateError> {
        let pkid = puback.pkid;
        let event = Event::Outgoing(Outgoing::PubAck(pkid));
        self.events.push_back(event);

        Ok(Some(Packet::PubAck(puback)))
    }

    fn outgoing_pubrec(&mut self, pubrec: PubRec) -> Result<Option<Packet>, StateError> {
        let pkid = pubrec.pkid;
        let event = Event::Outgoing(Outgoing::PubRec(pkid));
        self.events.push_back(event);

        Ok(Some(Packet::PubRec(pubrec)))
    }

    /// check when the last control packet/pingreq packet is received and return
    /// the status which tells if keep alive time has exceeded
    /// NOTE: status will be checked for zero keepalive times also
    fn outgoing_ping(&mut self) -> Result<Option<Packet>, StateError> {
        let elapsed_in = self.last_incoming.elapsed();
        let elapsed_out = self.last_outgoing.elapsed();

        // raise error if last ping didn't receive ack
        if self.await_pingresp {
            return Err(StateError::AwaitPingResp);
        }

        self.await_pingresp = true;

        debug!(
            "Pingreq, last incoming packet before {:?}, last outgoing request before {:?}",
            elapsed_in, elapsed_out,
        );

        let event = Event::Outgoing(Outgoing::PingReq);
        self.events.push_back(event);

        Ok(Some(Packet::PingReq(PingReq)))
    }

    fn outgoing_subscribe(
        &mut self,
        mut subscription: Subscribe,
    ) -> Result<Option<Packet>, StateError> {
        if subscription.filters.is_empty() {
            return Err(StateError::EmptySubscription);
        }

        let pkid = self.next_pkid()?;
        subscription.pkid = pkid;
        self.subscribing.insert(pkid);

        debug!(
            "Subscribe. Topics = {:?}, Pkid = {:?}",
            subscription.filters, subscription.pkid
        );

        let pkid = subscription.pkid;
        let event = Event::Outgoing(Outgoing::Subscribe(pkid));
        self.events.push_back(event);

        Ok(Some(Packet::Subscribe(subscription)))
    }

    fn outgoing_unsubscribe(
        &mut self,
        mut unsub: Unsubscribe,
    ) -> Result<Option<Packet>, StateError> {
        let pkid = self.next_pkid()?;
        unsub.pkid = pkid;
        self.subscribing.insert(pkid);

        debug!(
            "Unsubscribe. Topics = {:?}, Pkid = {:?}",
            unsub.filters, unsub.pkid
        );

        let pkid = unsub.pkid;
        let event = Event::Outgoing(Outgoing::Unsubscribe(pkid));
        self.events.push_back(event);

        Ok(Some(Packet::Unsubscribe(unsub)))
    }

    fn outgoing_disconnect(
        &mut self,
        reason: DisconnectReasonCode,
    ) -> Result<Option<Packet>, StateError> {
        debug!("Disconnect with {:?}", reason);
        let event = Event::Outgoing(Outgoing::Disconnect);
        self.events.push_back(event);

        Ok(Some(Packet::Disconnect(Disconnect::new(reason))))
    }

    fn save_pubrel(&mut self, mut pubrel: PubRel) -> Result<PubRel, StateError> {
        let pubrel = match pubrel.pkid {
            // consider PacketIdentifier(0) as uninitialized packets
            0 => {
                pubrel.pkid = self.next_pkid()?;
                pubrel
            }
            _ => pubrel,
        };

        // The publish that has the packet id isn't released yet
        if self.is_unacked(pubrel.pkid) {
            return Err(StateError::InvalidState);
        }
        self.track(pubrel.pkid, None);
        Ok(pubrel)
    }

    fn is_pkid_in_use(&self, pkid: u16) -> bool {
        self.outgoing.contains_key(&pkid) || self.subscribing.contains(&pkid)
    }

    pub(crate) fn has_free_pkid(&self) -> bool {
        self.outgoing.len() + self.subscribing.len() < u16::MAX as usize
    }

    /// http://stackoverflow.com/questions/11115364/mqtt-messageid-practical-implementation
    /// Packet ids cycle through 1..=65535 and skip the ones in use. They are independent of the
    /// inflight window, which only limits how many publishes are inflight.
    fn next_pkid(&mut self) -> Result<u16, StateError> {
        if !self.has_free_pkid() {
            return Err(StateError::InvalidState);
        }
        loop {
            self.last_pkid = self.last_pkid.checked_add(1).unwrap_or(1);
            if !self.is_pkid_in_use(self.last_pkid) {
                return Ok(self.last_pkid);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::mqttbytes::v5::*;
    use super::mqttbytes::*;
    use super::{Event, Incoming, Outgoing, Request};
    use super::{MqttState, StateError};
    use bytes::BytesMut;

    fn build_outgoing_publish(qos: QoS) -> Publish {
        let topic = "hello/world".to_owned();
        let payload = vec![1, 2, 3];

        let mut publish = Publish::new(topic, QoS::AtLeastOnce, payload, None);
        publish.qos = qos;
        publish
    }

    fn build_incoming_publish(qos: QoS, pkid: u16) -> Publish {
        let topic = "hello/world".to_owned();
        let payload = vec![1, 2, 3];

        let mut publish = Publish::new(topic, QoS::AtLeastOnce, payload, None);
        publish.pkid = pkid;
        publish.qos = qos;
        publish
    }

    fn build_mqttstate() -> MqttState {
        MqttState::new(u16::MAX, false)
    }

    #[test]
    fn next_pkid_increments_as_expected() {
        let mut mqtt = build_mqttstate();

        for expected in 1..=100 {
            assert_eq!(mqtt.next_pkid().unwrap(), expected);
        }

        // 0 is not a valid packet id
        mqtt.last_pkid = u16::MAX;
        assert_eq!(mqtt.next_pkid().unwrap(), 1);
    }

    #[test]
    fn outgoing_publish_should_set_pkid_and_add_publish_to_queue() {
        let mut mqtt = build_mqttstate();

        // QoS0 Publish
        let publish = build_outgoing_publish(QoS::AtMostOnce);

        // QoS 0 publish shouldn't be saved in queue
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 0);
        assert_eq!(mqtt.inflight(), 0);

        // QoS1 Publish
        let publish = build_outgoing_publish(QoS::AtLeastOnce);

        // Packet id should be set and publish should be saved in queue
        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 1);
        assert_eq!(mqtt.inflight(), 1);

        // Packet id should be incremented and publish should be saved in queue
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 2);
        assert_eq!(mqtt.inflight(), 2);

        // QoS1 Publish
        let publish = build_outgoing_publish(QoS::ExactlyOnce);

        // Packet id should be set and publish should be saved in queue
        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 3);
        assert_eq!(mqtt.inflight(), 3);

        // Packet id should be incremented and publish should be saved in queue
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 4);
        assert_eq!(mqtt.inflight(), 4);
    }

    #[test]
    fn outgoing_publish_with_max_inflight_is_ok() {
        let mut mqtt = MqttState::new(2, false);

        // QoS2 publish
        let publish = build_outgoing_publish(QoS::ExactlyOnce);

        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 1);
        assert_eq!(mqtt.inflight(), 1);

        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 2);
        assert_eq!(mqtt.inflight(), 2);

        // The packet id doesn't start over at the limit, where 1 is still in use
        mqtt.handle_incoming_puback(&PubAck::new(2, None)).unwrap();
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 3);
        assert_eq!(mqtt.inflight(), 2);

        // The rest of the QoS 2 flow works past the limit as well
        mqtt.handle_incoming_pubrec(&PubRec::new(3, None)).unwrap();
        mqtt.handle_incoming_pubcomp(&PubComp::new(3, None))
            .unwrap();
        assert_eq!(mqtt.inflight(), 1);
    }

    #[test]
    fn packet_ids_in_use_are_skipped() {
        let mut mqtt = build_mqttstate();
        let mut publish = build_outgoing_publish(QoS::ExactlyOnce);
        mqtt.outgoing_publish(publish.clone()).unwrap();
        mqtt.outgoing_publish(publish.clone()).unwrap();
        // The packet id is still in use after PUBREC
        mqtt.handle_incoming_pubrec(&PubRec::new(2, None)).unwrap();
        let filter = Filter::new("hello/world", QoS::AtMostOnce);
        mqtt.outgoing_subscribe(Subscribe::new(filter, None))
            .unwrap();
        mqtt.outgoing_unsubscribe(Unsubscribe::new("hello/world", None))
            .unwrap();

        // Same as 65535 packet ids later
        mqtt.last_pkid = 0;
        mqtt.outgoing_publish(publish.clone()).unwrap();
        assert_eq!(mqtt.last_pkid, 5);

        // SUBACK and UNSUBACK free their packet ids
        let mut suback = SubAck {
            pkid: 3,
            return_codes: vec![],
            properties: None,
        };
        mqtt.handle_incoming_suback(&mut suback).unwrap();
        let mut unsuback = UnsubAck {
            pkid: 4,
            reasons: vec![],
            properties: None,
        };
        mqtt.handle_incoming_unsuback(&mut unsuback).unwrap();
        mqtt.last_pkid = 0;
        for expected in [3, 4] {
            mqtt.outgoing_publish(publish.clone()).unwrap();
            assert_eq!(mqtt.last_pkid, expected);
        }

        // A request that comes with a packet id in use doesn't replace the older publish
        publish.pkid = 1;
        mqtt.outgoing_publish(publish).unwrap();
        assert_eq!(mqtt.last_pkid, 6);
        assert_eq!(mqtt.inflight(), 6);
    }

    #[test]
    fn next_pkid_fails_when_all_packet_ids_are_in_use() {
        let mut mqtt = build_mqttstate();
        for _ in 1..=u16::MAX {
            mqtt.outgoing_publish(build_outgoing_publish(QoS::AtLeastOnce))
                .unwrap();
        }
        assert!(matches!(mqtt.next_pkid(), Err(StateError::InvalidState)));

        mqtt.handle_incoming_puback(&PubAck::new(7, None)).unwrap();
        assert_eq!(mqtt.next_pkid().unwrap(), 7);
    }

    #[test]
    fn clean_keeps_the_send_order_after_packet_ids_wrap() {
        let mut mqtt = build_mqttstate();
        let publish = build_outgoing_publish(QoS::ExactlyOnce);
        mqtt.outgoing_publish(publish.clone()).unwrap();
        // 1 stays unacked for a full cycle, so the packet ids go 65533, 65534, 65535, 2
        mqtt.last_pkid = u16::MAX - 3;
        for _ in 0..4 {
            mqtt.outgoing_publish(publish.clone()).unwrap();
        }
        // Releases follow the order of the PUBRECs
        mqtt.handle_incoming_pubrec(&PubRec::new(65535, None))
            .unwrap();
        mqtt.handle_incoming_pubrec(&PubRec::new(2, None)).unwrap();

        let requests: Vec<_> = mqtt
            .clean()
            .iter()
            .map(|request| match request {
                Request::PubRel(pubrel) => ("release", pubrel.pkid),
                Request::Publish(publish) if publish.dup => ("publish", publish.pkid),
                request => panic!("Unexpected request: {request:?}"),
            })
            .collect();
        assert_eq!(
            requests,
            [
                ("release", 65535),
                ("release", 2),
                ("publish", 1),
                ("publish", 65533),
                ("publish", 65534),
            ]
        );
        assert_eq!(mqtt.inflight(), 0);
    }

    #[test]
    fn acks_with_errors_free_the_window() {
        let mut mqtt = build_mqttstate();
        for qos in [QoS::AtLeastOnce, QoS::ExactlyOnce, QoS::ExactlyOnce] {
            mqtt.outgoing_publish(build_outgoing_publish(qos)).unwrap();
        }
        assert_eq!(mqtt.inflight(), 3);

        let mut puback = PubAck::new(1, None);
        puback.reason = PubAckReason::NotAuthorized;
        mqtt.handle_incoming_puback(&puback).unwrap();
        assert_eq!(mqtt.inflight(), 2);

        let mut pubrec = PubRec::new(2, None);
        pubrec.reason = PubRecReason::NotAuthorized;
        mqtt.handle_incoming_pubrec(&pubrec).unwrap();
        assert_eq!(mqtt.inflight(), 1);

        mqtt.handle_incoming_pubrec(&PubRec::new(3, None)).unwrap();
        let mut pubcomp = PubComp::new(3, None);
        pubcomp.reason = PubCompReason::PacketIdentifierNotFound;
        mqtt.handle_incoming_pubcomp(&pubcomp).unwrap();
        assert_eq!(mqtt.inflight(), 0);
    }

    #[test]
    fn incoming_publish_should_be_added_to_queue_correctly() {
        let mut mqtt = build_mqttstate();

        // QoS0, 1, 2 Publishes
        let mut publish1 = build_incoming_publish(QoS::AtMostOnce, 1);
        let mut publish2 = build_incoming_publish(QoS::AtLeastOnce, 2);
        let mut publish3 = build_incoming_publish(QoS::ExactlyOnce, 3);

        mqtt.handle_incoming_publish(&mut publish1).unwrap();
        mqtt.handle_incoming_publish(&mut publish2).unwrap();
        mqtt.handle_incoming_publish(&mut publish3).unwrap();

        // only qos2 publish should be add to queue
        assert!(mqtt.incoming_pub.contains(3));
    }

    #[test]
    fn incoming_publish_should_be_acked() {
        let mut mqtt = build_mqttstate();

        // QoS0, 1, 2 Publishes
        let mut publish1 = build_incoming_publish(QoS::AtMostOnce, 1);
        let mut publish2 = build_incoming_publish(QoS::AtLeastOnce, 2);
        let mut publish3 = build_incoming_publish(QoS::ExactlyOnce, 3);

        mqtt.handle_incoming_publish(&mut publish1).unwrap();
        mqtt.handle_incoming_publish(&mut publish2).unwrap();
        mqtt.handle_incoming_publish(&mut publish3).unwrap();

        if let Event::Outgoing(Outgoing::PubAck(pkid)) = mqtt.events[0] {
            assert_eq!(pkid, 2);
        } else {
            panic!("missing puback");
        }

        if let Event::Outgoing(Outgoing::PubRec(pkid)) = mqtt.events[1] {
            assert_eq!(pkid, 3);
        } else {
            panic!("missing PubRec");
        }
    }

    #[test]
    fn incoming_publish_should_not_be_acked_with_manual_acks() {
        let mut mqtt = build_mqttstate();
        mqtt.manual_acks = true;

        // QoS0, 1, 2 Publishes
        let mut publish1 = build_incoming_publish(QoS::AtMostOnce, 1);
        let mut publish2 = build_incoming_publish(QoS::AtLeastOnce, 2);
        let mut publish3 = build_incoming_publish(QoS::ExactlyOnce, 3);

        mqtt.handle_incoming_publish(&mut publish1).unwrap();
        mqtt.handle_incoming_publish(&mut publish2).unwrap();
        mqtt.handle_incoming_publish(&mut publish3).unwrap();

        assert!(mqtt.incoming_pub.contains(3));
        assert!(mqtt.events.is_empty());
    }

    #[test]
    fn incoming_qos2_publish_should_send_rec_to_network_and_publish_to_user() {
        let mut mqtt = build_mqttstate();
        let mut publish = build_incoming_publish(QoS::ExactlyOnce, 1);

        match mqtt.handle_incoming_publish(&mut publish).unwrap().unwrap() {
            Packet::PubRec(pubrec) => assert_eq!(pubrec.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }
    }

    #[test]
    fn incoming_puback_should_remove_correct_publish_from_queue() {
        let mut mqtt = build_mqttstate();

        let publish1 = build_outgoing_publish(QoS::AtLeastOnce);
        let publish2 = build_outgoing_publish(QoS::ExactlyOnce);

        mqtt.outgoing_publish(publish1).unwrap();
        mqtt.outgoing_publish(publish2).unwrap();
        assert_eq!(mqtt.inflight(), 2);

        mqtt.handle_incoming_puback(&PubAck::new(1, None)).unwrap();
        assert_eq!(mqtt.inflight(), 1);

        mqtt.handle_incoming_puback(&PubAck::new(2, None)).unwrap();
        assert_eq!(mqtt.inflight(), 0);

        assert!(!mqtt.is_unacked(1));
        assert!(!mqtt.is_unacked(2));
    }

    #[test]
    fn incoming_puback_with_pkid_greater_than_max_inflight_should_be_handled_gracefully() {
        let mut mqtt = build_mqttstate();

        let got = mqtt
            .handle_incoming_puback(&PubAck::new(101, None))
            .unwrap_err();

        match got {
            StateError::Unsolicited(pkid) => assert_eq!(pkid, 101),
            e => panic!("Unexpected error: {}", e),
        }
    }

    #[test]
    fn acks_out_of_sequence_are_unsolicited() {
        let mut mqtt = build_mqttstate();
        mqtt.outgoing_publish(build_outgoing_publish(QoS::ExactlyOnce))
            .unwrap();
        let (puback, pubrec) = (PubAck::new(1, None), PubRec::new(1, None));
        let pubcomp = PubComp::new(1, None);

        assert!(mqtt.handle_incoming_pubcomp(&pubcomp).is_err());
        assert!(mqtt.outgoing_pubrel(PubRel::new(1, None)).is_err());
        assert!(mqtt.is_unacked(1));

        mqtt.handle_incoming_pubrec(&pubrec).unwrap();
        assert!(mqtt.handle_incoming_pubrec(&pubrec).is_err());
        assert!(mqtt.handle_incoming_puback(&puback).is_err());
        assert_eq!(mqtt.inflight(), 1);

        mqtt.handle_incoming_pubcomp(&pubcomp).unwrap();
        assert_eq!(mqtt.inflight(), 0);
    }

    #[test]
    fn publishes_that_are_not_allowed_are_rejected() {
        let mut mqtt = build_mqttstate();
        mqtt.broker_topic_alias_max = 1;
        let publish = |topic: &str, props| Publish::new(topic, QoS::AtLeastOnce, "", Some(props));
        let props = PublishProperties::default;
        let too_long = "a".repeat(65536);

        let topics = ["", "a\0b", "a/+", "#", &too_long];
        let mut forbidden: Vec<_> = topics.map(|topic| publish(topic, props())).to_vec();
        // The broker doesn't know this topic alias
        let mut alias = props();
        alias.topic_alias = Some(1);
        forbidden.push(publish("", alias));

        let mut all_props = vec![props(); 7];
        all_props[0].payload_format_indicator = Some(2);
        all_props[1].topic_alias = Some(0);
        all_props[2].response_topic = Some("a/#".to_owned());
        all_props[3].correlation_data = Some(too_long.clone().into());
        all_props[4].user_properties = vec![("a".to_owned(), "\0".to_owned())];
        all_props[5].subscription_identifiers = vec![1];
        all_props[6].content_type = Some(too_long);
        forbidden.extend(all_props.into_iter().map(|props| publish("a", props)));

        for publish in forbidden {
            let result = mqtt.outgoing_publish(publish.clone());
            assert!(result.is_err(), "{publish:?}");
        }
        assert_eq!(mqtt.inflight(), 0);

        let longest = "a".repeat(65535);
        mqtt.outgoing_publish(publish(&longest, props())).unwrap();
    }

    #[test]
    fn topic_aliases_stand_for_the_last_topic() {
        let publish = |topic: &str| {
            let props = PublishProperties {
                topic_alias: Some(1),
                ..Default::default()
            };
            Publish::new(topic, QoS::AtLeastOnce, "", Some(props))
        };
        let sent_topic =
            |mqtt: &mut MqttState, topic: &str| match mqtt.outgoing_publish(publish(topic)) {
                Ok(Some(Packet::Publish(publish))) => publish.topic,
                result => panic!("Expected a publish, got {result:?}"),
            };

        // Topic Alias Maximum 1, and no retained messages
        let mut connack = build_connack(&[0x22, 0, 1, 0x25, 0]);
        let mut mqtt = build_mqttstate();
        mqtt.handle_incoming_connack(&mut connack).unwrap();
        for topic in ["a", "", "b", ""] {
            assert_eq!(sent_topic(&mut mqtt, topic), topic);
        }
        // The broker doesn't get the topic of a rejected publish, so the next one needs it
        let mut rejected = publish("c");
        rejected.retain = true;
        assert!(mqtt.outgoing_publish(rejected).is_err());
        assert_eq!(sent_topic(&mut mqtt, ""), "c");

        let resent: Vec<_> = mqtt
            .clean()
            .into_iter()
            .map(|request| match request {
                Request::Publish(publish) => {
                    assert_eq!(publish.properties, Some(PublishProperties::default()));
                    publish.topic
                }
                request => panic!("Unexpected request: {request:?}"),
            })
            .collect();
        assert_eq!(resent, ["a", "a", "b", "b", "c"]);

        // The next connection doesn't know the alias. The client only knows it with the session
        connack.session_present = true;
        mqtt.handle_incoming_connack(&mut connack).unwrap();
        assert_eq!(sent_topic(&mut mqtt, ""), "c");
        connack.session_present = false;
        mqtt.handle_incoming_connack(&mut connack).unwrap();
        assert!(mqtt.outgoing_publish(publish("")).is_err());
    }

    fn build_connack(properties: &[u8]) -> ConnAck {
        let len = properties.len() as u8;
        let mut packet = BytesMut::from(&[0x20, len + 3, 0, 0, len][..]);
        packet.extend_from_slice(properties);
        match Packet::read(&mut packet, None).unwrap() {
            Packet::ConnAck(connack) => connack,
            packet => panic!("Expected a CONNACK, got {packet:?}"),
        }
    }

    #[test]
    fn limits_follow_the_last_connack() {
        let publish = build_outgoing_publish(QoS::AtLeastOnce);
        let qos2 = build_outgoing_publish(QoS::ExactlyOnce);
        let mut retained = publish.clone();
        retained.retain = true;
        let mut large = publish.clone();
        large.payload = vec![0; 100].into();
        let mut with_alias = publish;
        with_alias.properties = Some(PublishProperties {
            topic_alias: Some(5),
            ..Default::default()
        });

        let mut mqtt = build_mqttstate();
        let limits = [
            &[0x21, 0, 7][..],     // Receive Maximum
            &[0x24, 1],            // Maximum QoS
            &[0x25, 0],            // Retain Available
            &[0x27, 0, 0, 0, 100], // Maximum Packet Size
            &[0x22, 0, 5],         // Topic Alias Maximum
        ];
        mqtt.handle_incoming_connack(&mut build_connack(&limits.concat()))
            .unwrap();
        assert_eq!(mqtt.max_outgoing_inflight, 7);
        for publish in [&qos2, &retained, &large] {
            assert!(mqtt.outgoing_publish(publish.clone()).is_err());
        }
        mqtt.outgoing_publish(with_alias.clone()).unwrap();

        // Without the properties, the defaults apply again
        mqtt.handle_incoming_connack(&mut build_connack(&[]))
            .unwrap();
        assert_eq!(mqtt.max_outgoing_inflight, u16::MAX);
        for publish in [qos2, retained, large] {
            mqtt.outgoing_publish(publish).unwrap();
        }
        assert!(mqtt.outgoing_publish(with_alias).is_err());
        assert_eq!(mqtt.inflight(), 4);
    }

    #[test]
    fn incoming_pubrec_should_release_publish_from_queue_and_add_relid_to_rel_queue() {
        let mut mqtt = build_mqttstate();

        let publish1 = build_outgoing_publish(QoS::AtLeastOnce);
        let publish2 = build_outgoing_publish(QoS::ExactlyOnce);

        let _publish_out = mqtt.outgoing_publish(publish1);
        let _publish_out = mqtt.outgoing_publish(publish2);

        mqtt.handle_incoming_pubrec(&PubRec::new(2, None)).unwrap();
        assert_eq!(mqtt.inflight(), 2);

        // check if the remaining element's pkid is 1
        assert!(mqtt.is_unacked(1));

        // check if the qos2 element's release pkid is 2
        assert!(mqtt.outgoing[&2].publish.is_none());
    }

    #[test]
    fn incoming_pubrec_should_send_release_to_network_and_nothing_to_user() {
        let mut mqtt = build_mqttstate();

        let publish = build_outgoing_publish(QoS::ExactlyOnce);
        match mqtt.outgoing_publish(publish).unwrap().unwrap() {
            Packet::Publish(publish) => assert_eq!(publish.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }

        match mqtt
            .handle_incoming_pubrec(&PubRec::new(1, None))
            .unwrap()
            .unwrap()
        {
            Packet::PubRel(pubrel) => assert_eq!(pubrel.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }
    }

    #[test]
    fn incoming_pubrel_should_send_comp_to_network_and_nothing_to_user() {
        let mut mqtt = build_mqttstate();
        let mut publish = build_incoming_publish(QoS::ExactlyOnce, 1);

        match mqtt.handle_incoming_publish(&mut publish).unwrap().unwrap() {
            Packet::PubRec(pubrec) => assert_eq!(pubrec.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }

        match mqtt
            .handle_incoming_pubrel(&PubRel::new(1, None))
            .unwrap()
            .unwrap()
        {
            Packet::PubComp(pubcomp) => assert_eq!(pubcomp.pkid, 1),
            packet => panic!("Invalid network request: {:?}", packet),
        }
    }

    #[test]
    fn incoming_pubcomp_should_release_correct_pkid_from_release_queue() {
        let mut mqtt = build_mqttstate();
        let publish = build_outgoing_publish(QoS::ExactlyOnce);

        mqtt.outgoing_publish(publish).unwrap();
        mqtt.handle_incoming_pubrec(&PubRec::new(1, None)).unwrap();

        mqtt.handle_incoming_pubcomp(&PubComp::new(1, None))
            .unwrap();
        assert_eq!(mqtt.inflight(), 0);
    }

    #[test]
    fn outgoing_ping_handle_should_throw_errors_for_no_pingresp() {
        let mut mqtt = build_mqttstate();
        mqtt.outgoing_ping().unwrap();

        // network activity other than pingresp
        let publish = build_outgoing_publish(QoS::AtLeastOnce);
        mqtt.handle_outgoing_packet(Request::Publish(publish))
            .unwrap();
        mqtt.handle_incoming_packet(Incoming::PubAck(PubAck::new(1, None)))
            .unwrap();

        // should throw error because we didn't get pingresp for previous ping
        match mqtt.outgoing_ping() {
            Ok(_) => panic!("Should throw pingresp await error"),
            Err(StateError::AwaitPingResp) => (),
            Err(e) => panic!("Should throw pingresp await error. Error = {:?}", e),
        }
    }

    #[test]
    fn outgoing_ping_handle_should_succeed_if_pingresp_is_received() {
        let mut mqtt = build_mqttstate();

        // should ping
        mqtt.outgoing_ping().unwrap();
        mqtt.handle_incoming_packet(Incoming::PingResp(PingResp))
            .unwrap();

        // should ping
        mqtt.outgoing_ping().unwrap();
    }
}
