//! Recording metadata as RFC 7865 writes it: the XML a SIPREC recording
//! client (SRC) sends a recording server (SRS) in its INVITE, and the
//! partial updates it sends after.
//!
//! [`crate::metadata`] is forge-api's own model of a recording, serialized
//! by serde; it has no namespace, ids or associations, so a recording
//! server cannot tell from it whose stream is whose. This module is the
//! RFC's own shape, element for element (§6, the schema of §9):
//!
//! ```xml
//! <recording xmlns="urn:ietf:params:xml:ns:recording:1">
//!   <datamode>complete</datamode>
//!   <session session_id="…"><sipSessionID>…</sipSessionID><start-time>…</start-time></session>
//!   <participant participant_id="…"><nameID aor="sip:alice@example.com"><name>Alice</name></nameID></participant>
//!   <stream stream_id="…" session_id="…"><label>1</label></stream>
//!   <sessionrecordingassoc session_id="…"><associate-time>…</associate-time></sessionrecordingassoc>
//!   <participantsessionassoc participant_id="…" session_id="…"><associate-time>…</associate-time></participantsessionassoc>
//!   <participantstreamassoc participant_id="…"><send>…</send><recv>…</recv></participantstreamassoc>
//! </recording>
//! ```
//!
//! Ids are UUIDs in base64 (RFC 7865 §6.9, RFC 4648 §4). [`Metadata::parse`]
//! reads what [`Metadata::to_xml`] writes and what another SRC sends,
//! refusing DTDs and oversized documents as [`crate::metadata`] does.

use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use quick_xml::events::Event;
use std::fmt::Write as _;

/// The namespace every RFC 7865 document is in.
pub const NAMESPACE: &str = "urn:ietf:params:xml:ns:recording:1";

/// The content type of RFC 7865 metadata in a SIPREC body (RFC 7866 §9.1).
pub const CONTENT_TYPE: &str = "application/rs-metadata+xml";

/// A new RFC 7865 id: a random UUID, base64.
pub fn new_id() -> String {
    base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::new_v4().as_bytes())
}

/// Whether the document is the whole state or a change to it (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataMode {
    #[default]
    Complete,
    Partial,
}

/// A communication session being recorded (§6.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    pub id: String,
    /// The recorded call's Session-ID (RFC 7989), when it has one.
    pub sip_session_id: Option<String>,
    pub start_time: Option<DateTime<Utc>>,
    pub stop_time: Option<DateTime<Utc>>,
}

/// A party to the session (§6.5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Participant {
    pub id: String,
    /// Its address of record: a SIP or tel URI.
    pub aor: Option<String>,
    /// Its display name.
    pub name: Option<String>,
}

/// A media stream of the session, by the `a=label` of its SDP section in
/// the recording session (§6.6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stream {
    pub id: String,
    pub session_id: String,
    pub label: String,
}

/// When a session is part of the recording (§6.8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionRecordingAssoc {
    pub session_id: String,
    pub associate_time: Option<DateTime<Utc>>,
    pub disassociate_time: Option<DateTime<Utc>>,
}

/// When a participant is in a session (§6.8.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParticipantSessionAssoc {
    pub participant_id: String,
    pub session_id: String,
    pub associate_time: Option<DateTime<Utc>>,
    pub disassociate_time: Option<DateTime<Utc>>,
}

/// Which streams a participant sends and receives (§6.8.4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParticipantStreamAssoc {
    pub participant_id: String,
    pub send: Vec<String>,
    pub recv: Vec<String>,
}

/// One RFC 7865 document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Metadata {
    pub datamode: DataMode,
    pub sessions: Vec<Session>,
    pub participants: Vec<Participant>,
    pub streams: Vec<Stream>,
    pub session_recording: Vec<SessionRecordingAssoc>,
    pub participant_sessions: Vec<ParticipantSessionAssoc>,
    pub participant_streams: Vec<ParticipantStreamAssoc>,
}

/// A two-party call's recording, as [`Metadata::two_party`] made it: the
/// ids a later partial update names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoParty {
    pub session_id: String,
    /// The caller's participant id and the id of the stream they send.
    pub caller: (String, String),
    /// The callee's.
    pub callee: (String, String),
}

/// Why a document was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    #[error("refused: {0}")]
    Refused(String),
    #[error("not RFC 7865 metadata: {0}")]
    Invalid(String),
}

fn time(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn escape(s: &str) -> std::borrow::Cow<'_, str> {
    quick_xml::escape::escape(s)
}

impl Metadata {
    /// A two-party call being recorded from `now`: its session, the caller
    /// and the callee with their streams labelled `caller_label` and
    /// `callee_label` (the `a=label` of each SDP section), and who sends
    /// and receives which.
    pub fn two_party(
        now: DateTime<Utc>,
        sip_session_id: Option<String>,
        caller: Participant,
        callee: Participant,
        caller_label: &str,
        callee_label: &str,
    ) -> (Self, TwoParty) {
        let session_id = new_id();
        let (caller_stream, callee_stream) = (new_id(), new_id());
        let ids = TwoParty {
            session_id: session_id.clone(),
            caller: (caller.id.clone(), caller_stream.clone()),
            callee: (callee.id.clone(), callee_stream.clone()),
        };
        let participant_sessions = [&caller, &callee]
            .iter()
            .map(|p| ParticipantSessionAssoc {
                participant_id: p.id.clone(),
                session_id: session_id.clone(),
                associate_time: Some(now),
                disassociate_time: None,
            })
            .collect();
        let metadata = Self {
            datamode: DataMode::Complete,
            sessions: vec![Session {
                id: session_id.clone(),
                sip_session_id,
                start_time: Some(now),
                stop_time: None,
            }],
            streams: vec![
                Stream {
                    id: caller_stream.clone(),
                    session_id: session_id.clone(),
                    label: caller_label.to_string(),
                },
                Stream {
                    id: callee_stream.clone(),
                    session_id: session_id.clone(),
                    label: callee_label.to_string(),
                },
            ],
            session_recording: vec![SessionRecordingAssoc {
                session_id: session_id.clone(),
                associate_time: Some(now),
                disassociate_time: None,
            }],
            participant_sessions,
            participant_streams: vec![
                ParticipantStreamAssoc {
                    participant_id: caller.id.clone(),
                    send: vec![caller_stream.clone()],
                    recv: vec![callee_stream.clone()],
                },
                ParticipantStreamAssoc {
                    participant_id: callee.id.clone(),
                    send: vec![callee_stream],
                    recv: vec![caller_stream],
                },
            ],
            participants: vec![caller, callee],
        };
        (metadata, ids)
    }

    /// A partial update (§6.1): `leaving` leaves the session at `now`, and
    /// `joining` takes their place, sending and receiving their streams —
    /// a transfer's new party.
    pub fn replaced(
        ids: &TwoParty,
        now: DateTime<Utc>,
        leaving: &str,
        joining: Participant,
    ) -> Self {
        let (send, recv) = if leaving == ids.caller.0 {
            (ids.caller.1.clone(), ids.callee.1.clone())
        } else {
            (ids.callee.1.clone(), ids.caller.1.clone())
        };
        Self {
            datamode: DataMode::Partial,
            participant_sessions: vec![
                ParticipantSessionAssoc {
                    participant_id: leaving.to_string(),
                    session_id: ids.session_id.clone(),
                    associate_time: None,
                    disassociate_time: Some(now),
                },
                ParticipantSessionAssoc {
                    participant_id: joining.id.clone(),
                    session_id: ids.session_id.clone(),
                    associate_time: Some(now),
                    disassociate_time: None,
                },
            ],
            participant_streams: vec![
                ParticipantStreamAssoc {
                    participant_id: leaving.to_string(),
                    send: Vec::new(),
                    recv: Vec::new(),
                },
                ParticipantStreamAssoc {
                    participant_id: joining.id.clone(),
                    send: vec![send],
                    recv: vec![recv],
                },
            ],
            participants: vec![joining],
            ..Self::default()
        }
    }

    /// A partial update ending the recording of the session at `now`
    /// (§6.3, §6.8.1).
    pub fn stopped(ids: &TwoParty, now: DateTime<Utc>) -> Self {
        Self {
            datamode: DataMode::Partial,
            sessions: vec![Session {
                id: ids.session_id.clone(),
                stop_time: Some(now),
                ..Session::default()
            }],
            session_recording: vec![SessionRecordingAssoc {
                session_id: ids.session_id.clone(),
                associate_time: None,
                disassociate_time: Some(now),
            }],
            ..Self::default()
        }
    }

    /// The document.
    pub fn to_xml(&self) -> String {
        let mut x = String::with_capacity(2048);
        x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n");
        let _ = write!(x, "<recording xmlns=\"{NAMESPACE}\">\r\n");
        let mode = match self.datamode {
            DataMode::Complete => "complete",
            DataMode::Partial => "partial",
        };
        let _ = write!(x, "  <datamode>{mode}</datamode>\r\n");
        for s in &self.sessions {
            let _ = write!(x, "  <session session_id=\"{}\">\r\n", escape(&s.id));
            if let Some(id) = &s.sip_session_id {
                let _ = write!(x, "    <sipSessionID>{}</sipSessionID>\r\n", escape(id));
            }
            if let Some(t) = &s.start_time {
                let _ = write!(x, "    <start-time>{}</start-time>\r\n", time(t));
            }
            if let Some(t) = &s.stop_time {
                let _ = write!(x, "    <stop-time>{}</stop-time>\r\n", time(t));
            }
            x.push_str("  </session>\r\n");
        }
        for p in &self.participants {
            let _ = write!(
                x,
                "  <participant participant_id=\"{}\">\r\n",
                escape(&p.id)
            );
            if p.aor.is_some() || p.name.is_some() {
                match &p.aor {
                    Some(aor) => {
                        let _ = write!(x, "    <nameID aor=\"{}\">\r\n", escape(aor));
                    }
                    None => x.push_str("    <nameID>\r\n"),
                }
                if let Some(name) = &p.name {
                    let _ = write!(x, "      <name>{}</name>\r\n", escape(name));
                }
                x.push_str("    </nameID>\r\n");
            }
            x.push_str("  </participant>\r\n");
        }
        for s in &self.streams {
            let _ = write!(
                x,
                "  <stream stream_id=\"{}\" session_id=\"{}\">\r\n    <label>{}</label>\r\n  </stream>\r\n",
                escape(&s.id),
                escape(&s.session_id),
                escape(&s.label)
            );
        }
        let times = |x: &mut String, a: &Option<DateTime<Utc>>, d: &Option<DateTime<Utc>>| {
            if let Some(t) = a {
                let _ = write!(x, "    <associate-time>{}</associate-time>\r\n", time(t));
            }
            if let Some(t) = d {
                let _ = write!(
                    x,
                    "    <disassociate-time>{}</disassociate-time>\r\n",
                    time(t)
                );
            }
        };
        for a in &self.session_recording {
            let _ = write!(
                x,
                "  <sessionrecordingassoc session_id=\"{}\">\r\n",
                escape(&a.session_id)
            );
            times(&mut x, &a.associate_time, &a.disassociate_time);
            x.push_str("  </sessionrecordingassoc>\r\n");
        }
        for a in &self.participant_sessions {
            let _ = write!(
                x,
                "  <participantsessionassoc participant_id=\"{}\" session_id=\"{}\">\r\n",
                escape(&a.participant_id),
                escape(&a.session_id)
            );
            times(&mut x, &a.associate_time, &a.disassociate_time);
            x.push_str("  </participantsessionassoc>\r\n");
        }
        for a in &self.participant_streams {
            let _ = write!(
                x,
                "  <participantstreamassoc participant_id=\"{}\">\r\n",
                escape(&a.participant_id)
            );
            for s in &a.send {
                let _ = write!(x, "    <send>{}</send>\r\n", escape(s));
            }
            for s in &a.recv {
                let _ = write!(x, "    <recv>{}</recv>\r\n", escape(s));
            }
            x.push_str("  </participantstreamassoc>\r\n");
        }
        x.push_str("</recording>\r\n");
        x
    }

    /// Read a document: one this module wrote, or another SRC's. Elements
    /// the RFC defines and this model does not keep (`group`,
    /// `extensiondata`, a participant's other names) are skipped.
    pub fn parse(xml: &str) -> Result<Self, MetadataError> {
        crate::metadata::validate_siprec_xml(xml).map_err(MetadataError::Refused)?;
        let mut reader = quick_xml::Reader::from_str(xml);
        // Not trimmed piece by piece: an entity's neighbours keep their
        // spaces. An element's whole text is trimmed when it closes.
        let mut m = Metadata::default();
        // The open elements, by local name, and the text of the innermost.
        let mut path: Vec<String> = Vec::new();
        let mut text = String::new();
        let mut saw_root = false;
        loop {
            let event = reader
                .read_event()
                .map_err(|e| MetadataError::Invalid(e.to_string()))?;
            match event {
                Event::Start(e) | Event::Empty(e) if path.is_empty() => {
                    let name = e.local_name().as_ref().to_string();
                    if name != "recording" {
                        return Err(MetadataError::Invalid(format!(
                            "the root is <{name}>, not <recording>"
                        )));
                    }
                    let ns = attr(&e, "xmlns")?;
                    if ns.as_deref() != Some(NAMESPACE) {
                        return Err(MetadataError::Invalid(format!(
                            "the namespace is {ns:?}, not {NAMESPACE}"
                        )));
                    }
                    saw_root = true;
                    path.push(name);
                }
                Event::Start(e) => {
                    let name = e.local_name().as_ref().to_string();
                    m.open(&path, &name, &e)?;
                    path.push(name);
                    text.clear();
                }
                Event::Empty(e) => {
                    let name = e.local_name().as_ref().to_string();
                    m.open(&path, &name, &e)?;
                    path.push(name);
                    m.close(&path, "")?;
                    path.pop();
                }
                Event::Text(t) => text.push_str(&t.xml10_content()),
                Event::CData(t) => text.push_str(&t.xml10_content()),
                Event::GeneralRef(r) => {
                    let raw = format!("&{};", r.xml10_content());
                    let resolved = quick_xml::escape::unescape(&raw)
                        .map_err(|e| MetadataError::Invalid(e.to_string()))?;
                    text.push_str(&resolved);
                }
                Event::End(_) => {
                    m.close(&path, text.trim())?;
                    text.clear();
                    path.pop();
                }
                Event::Eof => break,
                _ => {}
            }
        }
        if !saw_root {
            return Err(MetadataError::Invalid("no <recording>".into()));
        }
        Ok(m)
    }

    fn open(
        &mut self,
        path: &[String],
        name: &str,
        e: &quick_xml::events::BytesStart<'_>,
    ) -> Result<(), MetadataError> {
        let need = |key: &str| -> Result<String, MetadataError> {
            attr(e, key)?.ok_or_else(|| MetadataError::Invalid(format!("<{name}> has no {key}")))
        };
        let parent = path.last().map(String::as_str);
        match (parent, name) {
            (Some("recording"), "session") => self.sessions.push(Session {
                id: need("session_id")?,
                ..Session::default()
            }),
            (Some("recording"), "participant") => self.participants.push(Participant {
                id: need("participant_id")?,
                ..Participant::default()
            }),
            (Some("participant"), "nameID") => {
                if let Some(p) = self.participants.last_mut() {
                    if p.aor.is_none() {
                        p.aor = attr(e, "aor")?;
                    }
                }
            }
            (Some("recording"), "stream") => self.streams.push(Stream {
                id: need("stream_id")?,
                session_id: need("session_id")?,
                label: String::new(),
            }),
            (Some("recording"), "sessionrecordingassoc") => {
                self.session_recording.push(SessionRecordingAssoc {
                    session_id: need("session_id")?,
                    ..SessionRecordingAssoc::default()
                })
            }
            (Some("recording"), "participantsessionassoc") => {
                self.participant_sessions.push(ParticipantSessionAssoc {
                    participant_id: need("participant_id")?,
                    session_id: need("session_id")?,
                    ..ParticipantSessionAssoc::default()
                })
            }
            (Some("recording"), "participantstreamassoc") => {
                self.participant_streams.push(ParticipantStreamAssoc {
                    participant_id: need("participant_id")?,
                    ..ParticipantStreamAssoc::default()
                })
            }
            _ => {}
        }
        Ok(())
    }

    fn close(&mut self, path: &[String], text: &str) -> Result<(), MetadataError> {
        let n = path.len();
        let (Some(name), parent) = (
            path.last().map(String::as_str),
            n.checked_sub(2).map(|i| path[i].as_str()),
        ) else {
            return Ok(());
        };
        let when = || {
            DateTime::parse_from_rfc3339(text)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|e| MetadataError::Invalid(format!("<{name}> {text:?}: {e}")))
        };
        match (parent, name) {
            (Some("recording"), "datamode") => {
                self.datamode = match text {
                    "complete" => DataMode::Complete,
                    "partial" => DataMode::Partial,
                    other => {
                        return Err(MetadataError::Invalid(format!("datamode {other:?}")));
                    }
                }
            }
            (Some("session"), "sipSessionID") => {
                if let Some(s) = self.sessions.last_mut() {
                    s.sip_session_id = Some(text.to_string());
                }
            }
            (Some("session"), "start-time") => {
                let t = when()?;
                if let Some(s) = self.sessions.last_mut() {
                    s.start_time = Some(t);
                }
            }
            (Some("session"), "stop-time") => {
                let t = when()?;
                if let Some(s) = self.sessions.last_mut() {
                    s.stop_time = Some(t);
                }
            }
            (Some("nameID"), "name") => {
                if let Some(p) = self.participants.last_mut() {
                    if p.name.is_none() {
                        p.name = Some(text.to_string());
                    }
                }
            }
            (Some("stream"), "label") => {
                if let Some(s) = self.streams.last_mut() {
                    s.label = text.to_string();
                }
            }
            (Some(assoc), "associate-time" | "disassociate-time") => {
                let t = Some(when()?);
                let associate = name == "associate-time";
                let slot = match assoc {
                    "sessionrecordingassoc" => self.session_recording.last_mut().map(|a| {
                        if associate {
                            &mut a.associate_time
                        } else {
                            &mut a.disassociate_time
                        }
                    }),
                    "participantsessionassoc" => self.participant_sessions.last_mut().map(|a| {
                        if associate {
                            &mut a.associate_time
                        } else {
                            &mut a.disassociate_time
                        }
                    }),
                    _ => None,
                };
                if let Some(slot) = slot {
                    *slot = t;
                }
            }
            (Some("participantstreamassoc"), "send" | "recv") => {
                if let Some(a) = self.participant_streams.last_mut() {
                    let list = if name == "send" {
                        &mut a.send
                    } else {
                        &mut a.recv
                    };
                    list.push(text.to_string());
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The streams `participant_id` sends, by their labels: whose voice
    /// each SDP section of the recording session carries.
    pub fn labels_sent_by(&self, participant_id: &str) -> Vec<&str> {
        self.participant_streams
            .iter()
            .filter(|a| a.participant_id == participant_id)
            .flat_map(|a| a.send.iter())
            .filter_map(|id| self.streams.iter().find(|s| &s.id == id))
            .map(|s| s.label.as_str())
            .collect()
    }
}

fn attr(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Result<Option<String>, MetadataError> {
    for a in e.attributes() {
        let a = a.map_err(|e| MetadataError::Invalid(e.to_string()))?;
        if a.key.as_ref() == key {
            let v = a
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|e| MetadataError::Invalid(e.to_string()))?;
            return Ok(Some(v.into_owned()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn party(id: &str, aor: &str, name: &str) -> Participant {
        Participant {
            id: id.to_string(),
            aor: Some(aor.to_string()),
            name: Some(name.to_string()),
        }
    }

    #[test]
    fn ids_are_base64_uuids() {
        let id = new_id();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&id)
            .unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(id.len(), 24);
    }

    #[test]
    fn a_two_party_call_says_whose_stream_is_whose() {
        let now = at("2026-12-29T12:00:00Z");
        let (m, ids) = Metadata::two_party(
            now,
            Some("ab30317f1a784dc48ff824d0d3715d86".into()),
            party(&new_id(), "sip:alice@example.com", "Alice & Co"),
            party(&new_id(), "sip:bob@example.com", "Bob"),
            "1",
            "2",
        );
        let xml = m.to_xml();
        assert!(
            xml.contains(r#"<recording xmlns="urn:ietf:params:xml:ns:recording:1">"#),
            "{xml}"
        );
        assert!(xml.contains("<datamode>complete</datamode>"), "{xml}");
        assert!(
            xml.contains("<name>Alice &amp; Co</name>"),
            "escaped: {xml}"
        );
        assert!(
            xml.contains("<start-time>2026-12-29T12:00:00.000Z</start-time>"),
            "{xml}"
        );

        let back = Metadata::parse(&xml).unwrap();
        assert_eq!(back, m, "{xml}");
        assert_eq!(back.labels_sent_by(&ids.caller.0), vec!["1"]);
        assert_eq!(back.labels_sent_by(&ids.callee.0), vec!["2"]);
        assert_eq!(back.participants[0].name.as_deref(), Some("Alice & Co"));
    }

    #[test]
    fn a_transfer_and_the_end_are_partial_updates() {
        let now = at("2026-12-29T12:00:00Z");
        let (_, ids) = Metadata::two_party(
            now,
            None,
            party(&new_id(), "sip:alice@example.com", "Alice"),
            party(&new_id(), "sip:bob@example.com", "Bob"),
            "1",
            "2",
        );
        let carol = party(&new_id(), "sip:carol@example.com", "Carol");
        let later = at("2026-12-29T12:01:00Z");
        let update = Metadata::replaced(&ids, later, &ids.callee.0, carol.clone());
        let back = Metadata::parse(&update.to_xml()).unwrap();
        assert_eq!(back.datamode, DataMode::Partial);
        assert_eq!(back, update);
        let bob_left = &back.participant_sessions[0];
        assert_eq!(bob_left.participant_id, ids.callee.0);
        assert_eq!(bob_left.disassociate_time, Some(later));
        let carol_sends = &back.participant_streams[1];
        assert_eq!(carol_sends.participant_id, carol.id);
        assert_eq!(
            carol_sends.send,
            vec![ids.callee.1.clone()],
            "Bob's stream, now Carol's"
        );

        let end = Metadata::stopped(&ids, at("2026-12-29T12:02:00Z"));
        let back = Metadata::parse(&end.to_xml()).unwrap();
        assert_eq!(back, end);
        assert!(back.sessions[0].stop_time.is_some());
    }

    /// RFC 7865 §11's own example, abridged: what another SRC sends.
    #[test]
    fn the_rfc_s_example_is_read() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<recording xmlns='urn:ietf:params:xml:ns:recording:1'>
  <datamode>complete</datamode>
  <group group_id="7+OTCyoxTmqmqyA/1weDAg==">
    <associate-time>2010-12-16T23:41:07Z</associate-time>
  </group>
  <session session_id="hVpd7YQgRW2nD22h7q60JQ==">
    <sipSessionID>ab30317f1a784dc48ff824d0d3715d86;remote=47755a9de7794ba387653f2099600ef2</sipSessionID>
    <group-ref>7+OTCyoxTmqmqyA/1weDAg==</group-ref>
  </session>
  <participant participant_id="srfBElmCRp2QB23b7Mpk0w==">
    <nameID aor="sip:alice@atlanta.com">
      <name xml:lang="it">Alice</name>
    </nameID>
  </participant>
  <participant participant_id="zSfPoSvdSDCmU3A3TRDxAw==">
    <nameID aor="sip:bob@biloxy.com">
      <name xml:lang="it">Bob</name>
    </nameID>
  </participant>
  <stream stream_id="UAAMm5GRQKSCMVvLyl4rFw==" session_id="hVpd7YQgRW2nD22h7q60JQ==">
    <label>96</label>
  </stream>
  <stream stream_id="i1Pz3to5hGk8fuXl+PbwCw==" session_id="hVpd7YQgRW2nD22h7q60JQ==">
    <label>97</label>
  </stream>
  <participantstreamassoc participant_id="srfBElmCRp2QB23b7Mpk0w==">
    <send>i1Pz3to5hGk8fuXl+PbwCw==</send>
    <recv>UAAMm5GRQKSCMVvLyl4rFw==</recv>
  </participantstreamassoc>
  <participantstreamassoc participant_id="zSfPoSvdSDCmU3A3TRDxAw==">
    <send>UAAMm5GRQKSCMVvLyl4rFw==</send>
    <recv>i1Pz3to5hGk8fuXl+PbwCw==</recv>
  </participantstreamassoc>
</recording>"#;
        let m = Metadata::parse(xml).unwrap();
        assert_eq!(m.participants.len(), 2);
        assert_eq!(
            m.participants[0].aor.as_deref(),
            Some("sip:alice@atlanta.com")
        );
        assert_eq!(m.labels_sent_by("srfBElmCRp2QB23b7Mpk0w=="), vec!["97"]);
        assert_eq!(m.labels_sent_by("zSfPoSvdSDCmU3A3TRDxAw=="), vec!["96"]);
        assert!(m.sessions[0]
            .sip_session_id
            .as_deref()
            .unwrap()
            .contains(";remote="));
    }

    #[test]
    fn anything_else_is_refused() {
        assert!(
            Metadata::parse("<recording><datamode>complete</datamode></recording>").is_err(),
            "no namespace"
        );
        assert!(Metadata::parse(r#"<other xmlns="urn:ietf:params:xml:ns:recording:1"/>"#).is_err());
        let dtd = r#"<!DOCTYPE r [<!ENTITY x "y">]><recording xmlns="urn:ietf:params:xml:ns:recording:1"/>"#;
        assert!(matches!(
            Metadata::parse(dtd),
            Err(MetadataError::Refused(_))
        ));
        let bad_mode = r#"<recording xmlns="urn:ietf:params:xml:ns:recording:1"><datamode>some</datamode></recording>"#;
        assert!(Metadata::parse(bad_mode).is_err());
        let no_id =
            r#"<recording xmlns="urn:ietf:params:xml:ns:recording:1"><participant/></recording>"#;
        assert!(Metadata::parse(no_id).is_err());
    }
}
