//! A leg's media forked to somewhere else: a SIPREC recording server
//! (RFC 7866) or any listener that should receive one side of a call as it
//! happens.
//!
//! A fork has a port pair of its own, so the call's legs are untouched. It
//! is fed by the forwarding loop with each packet its leg sends **as it
//! arrived, after SRTP is removed and before any transcoding**: the same
//! codec, payload type and timing, no decoding and no re-encoding. On the
//! way out each packet is given the fork's own stream:
//!
//! - one SSRC for the fork's life, whatever the leg's SSRC does (a
//!   re-INVITE, a transfer to another phone, a socket swap);
//! - sequence numbers that go on from the last sent, keeping the leg's own
//!   gaps (loss stays visible) and never jumping when the leg's stream
//!   changes;
//! - timestamps that go on by the time that passed when the leg's stream
//!   changes or the fork resumes, so a recorder places the audio where it
//!   was spoken;
//! - the marker bit set on the first packet after such a change;
//! - no header extensions or CSRCs, which the receiver never negotiated;
//! - SRTP under the fork's own keys when it has them.
//!
//! A sender report goes to the receiver's RTCP address every five seconds
//! while packets are sent. A fork never slows the call: a send that would
//! block is dropped and counted.

use crate::session::{MediaSession, ParticipantLabel};
use forge_core::{ForgeError, Result};
use forge_rtp::srtp::{SrtpContext, SrtpKeyMaterial};
use forge_rtp::{PortPair, RtpPacket, RtpSocketPair};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// How often a fork reports on its stream.
const SR_INTERVAL: Duration = Duration::from_secs(5);

/// A sequence gap larger than this, or any step backwards, is the leg's
/// stream starting again rather than loss.
const MAX_SEQUENCE_GAP: u16 = 3000;

/// One fork of a session, as [`MediaSession::add_fork`] made it.
pub type ForkId = u64;

/// Where a fork sends and how.
#[derive(Debug, Clone)]
pub struct ForkTarget {
    /// The receiver's RTP address, from its SDP answer.
    pub rtp: SocketAddr,
    /// Its RTCP address: `rtp`'s port + 1 when `None` (RFC 3550 §11).
    pub rtcp: Option<SocketAddr>,
    /// The RTP clock rate of the leg's audio (8000 for G.711), used to
    /// carry time across a change of the leg's stream.
    pub clock_rate: u32,
    /// Keys to protect the fork's packets with; `None` sends plain RTP.
    pub srtp: Option<SrtpKeyMaterial>,
}

/// What a fork has sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForkStats {
    pub packets_sent: u64,
    pub octets_sent: u64,
    /// Packets dropped because the send would have blocked or failed.
    pub packets_dropped: u64,
}

pub(crate) struct Fork {
    id: ForkId,
    leg: ParticipantLabel,
    ports: PortPair,
    sockets: Arc<RtpSocketPair>,
    state: Mutex<ForkState>,
    srtp: Mutex<SrtpContext>,
    packets_sent: AtomicU64,
    octets_sent: AtomicU64,
    packets_dropped: AtomicU64,
    reporter: Mutex<Option<JoinHandle<()>>>,
}

struct ForkState {
    target: Option<ForkTarget>,
    paused: bool,
    out: Rewriter,
}

/// The fork's own stream, made from the leg's packets.
struct Rewriter {
    ssrc: u32,
    /// The leg's stream being followed, and how its numbers map to the
    /// fork's.
    run: Option<Run>,
    /// The highest sequence number sent, and the timestamp sent with it
    /// and when, to start the next run from.
    last: Option<(u16, u32, Instant)>,
    /// The next packet starts a new run: a resume.
    restart: bool,
}

struct Run {
    ssrc: u32,
    /// The highest of the leg's sequence numbers seen in this run.
    highest: u16,
    /// Added to the leg's sequence numbers and timestamps.
    sequence_offset: u16,
    timestamp_offset: u32,
}

/// How far behind the run's highest a packet may be and still be the same
/// run arriving out of order.
const MAX_REORDER: u16 = 100;

impl Rewriter {
    fn new() -> Self {
        Self {
            ssrc: rand::random(),
            run: None,
            last: None,
            restart: true,
        }
    }

    /// The header of the fork's packet for one of the leg's, sent `now`:
    /// its sequence number, its timestamp, and whether it starts a run.
    fn rewrite(
        &mut self,
        ssrc: u32,
        sequence: u16,
        timestamp: u32,
        clock_rate: u32,
        now: Instant,
    ) -> (u16, u32, bool) {
        let same_run = !self.restart
            && self.run.as_ref().is_some_and(|r| {
                let ahead = sequence.wrapping_sub(r.highest);
                let behind = r.highest.wrapping_sub(sequence);
                r.ssrc == ssrc && ((1..=MAX_SEQUENCE_GAP).contains(&ahead) || behind <= MAX_REORDER)
            });
        let starts = !same_run;
        if starts {
            // A new run goes on from the last packet sent, moved on by the
            // time that has passed since.
            let (next_sequence, start) = match self.last {
                Some((last_sequence, last_ts, at)) => {
                    let elapsed = now.saturating_duration_since(at);
                    let ticks = (elapsed.as_micros() as u64 * clock_rate as u64 / 1_000_000) as u32;
                    (
                        last_sequence.wrapping_add(1),
                        last_ts.wrapping_add(ticks.max(1)),
                    )
                }
                None => (rand::random(), rand::random()),
            };
            self.run = Some(Run {
                ssrc,
                highest: sequence,
                sequence_offset: next_sequence.wrapping_sub(sequence),
                timestamp_offset: start.wrapping_sub(timestamp),
            });
            self.restart = false;
        }
        let run = self.run.as_mut().expect("a run");
        let out_sequence = sequence.wrapping_add(run.sequence_offset);
        let out_timestamp = timestamp.wrapping_add(run.timestamp_offset);
        let newest = starts || (1..=MAX_SEQUENCE_GAP).contains(&sequence.wrapping_sub(run.highest));
        if newest {
            // A late packet keeps its place and moves nothing on.
            run.highest = sequence;
            self.last = Some((out_sequence, out_timestamp, now));
        }
        (out_sequence, out_timestamp, starts)
    }
}

impl Fork {
    fn send(&self, packet: &RtpPacket) {
        let now = Instant::now();
        let (rtp_to, data) = {
            let mut state = self.state.lock().expect("fork state");
            if state.paused {
                return;
            }
            let Some(target) = state.target.clone() else {
                return;
            };
            let (sequence, timestamp, restart) = state.out.rewrite(
                packet.header.ssrc,
                packet.header.sequence_number,
                packet.header.timestamp,
                target.clock_rate,
                now,
            );
            let marker = restart || packet.header.marker();
            let out = RtpPacket::build(
                packet.header.payload_type(),
                sequence,
                timestamp,
                state.out.ssrc,
                packet.payload.clone(),
                marker,
            );
            let plain = out.to_bytes();
            let data = match self.srtp.lock().expect("fork srtp").protect_rtp(&plain) {
                Ok(data) => data,
                Err(e) => {
                    tracing::debug!(fork = self.id, error = %e, "A forked packet could not be protected");
                    self.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            (target.rtp, data)
        };
        match self.sockets.rtp_socket().try_send_to(&data, rtp_to) {
            Ok(_) => {
                self.packets_sent.fetch_add(1, Ordering::Relaxed);
                self.octets_sent
                    .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
            }
            Err(_) => {
                self.packets_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn stats(&self) -> ForkStats {
        ForkStats {
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            octets_sent: self.octets_sent.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
        }
    }

    /// The sender report due now, protected, and where it goes.
    fn sender_report(&self) -> Option<(Vec<u8>, SocketAddr)> {
        let (ssrc, last, target) = {
            let state = self.state.lock().expect("fork state");
            let target = state.target.clone()?;
            let last = state.out.last.map(|(_, ts, at)| (ts, at));
            (state.out.ssrc, last, target)
        };
        let packets = self.packets_sent.load(Ordering::Relaxed);
        if packets == 0 {
            return None;
        }
        let (last_ts, at) = last?;
        let elapsed = Instant::now().saturating_duration_since(at);
        let ntp = forge_rtp::rtcp::ntp::now();
        let mut sr = forge_rtp::rtcp::SenderReport::new(ssrc);
        sr.ntp_timestamp_msw = (ntp >> 32) as u32;
        sr.ntp_timestamp_lsw = (ntp & 0xFFFF_FFFF) as u32;
        sr.rtp_timestamp = last_ts.wrapping_add(
            (elapsed.as_micros() as u64 * target.clock_rate as u64 / 1_000_000) as u32,
        );
        sr.sender_packet_count = packets as u32;
        sr.sender_octet_count = self.octets_sent.load(Ordering::Relaxed) as u32;
        let payload = sr.to_bytes();
        let header = forge_rtp::rtcp::RtcpHeader {
            version: 2,
            padding: false,
            count: 0,
            packet_type: forge_rtp::rtcp::RtcpPacketType::SR,
            length: (((4 + payload.len()) / 4) - 1) as u16,
        };
        let mut packet = header.to_bytes();
        packet.extend_from_slice(&payload);
        let data = self
            .srtp
            .lock()
            .expect("fork srtp")
            .protect_rtcp(&packet)
            .ok()?;
        let rtcp = target
            .rtcp
            .unwrap_or_else(|| SocketAddr::new(target.rtp.ip(), target.rtp.port() + 1));
        Some((data, rtcp))
    }
}

async fn report(fork: std::sync::Weak<Fork>) {
    let mut interval = tokio::time::interval(SR_INTERVAL);
    interval.tick().await;
    loop {
        interval.tick().await;
        let Some(fork) = fork.upgrade() else {
            return;
        };
        if let Some((data, to)) = fork.sender_report() {
            let _ = fork.sockets.rtcp_socket().try_send_to(&data, to);
        }
    }
}

impl MediaSession {
    /// Fork `leg`'s media: a port pair of its own is bound and returned for
    /// the SDP offered to the receiver. Nothing is sent until
    /// [`MediaSession::connect_fork`] names where to.
    pub async fn add_fork(self: &Arc<Self>, leg: ParticipantLabel) -> Result<(ForkId, PortPair)> {
        let (ports, sockets, mut guard) = crate::session::allocate_and_bind(
            self.port_pool(),
            self.config().socket_config.clone(),
            self.config().min_free_port_pairs,
        )
        .await?;
        guard.disarm();
        let id = self.next_fork_id();
        let fork = Arc::new(Fork {
            id,
            leg,
            ports,
            sockets: Arc::new(sockets),
            state: Mutex::new(ForkState {
                target: None,
                paused: false,
                out: Rewriter::new(),
            }),
            srtp: Mutex::new(SrtpContext::new()),
            packets_sent: AtomicU64::new(0),
            octets_sent: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            reporter: Mutex::new(None),
        });
        // A session on the kernel's fast path is brought back to the
        // forwarding loop, which feeds the fork.
        #[cfg(all(target_os = "linux", feature = "xdp"))]
        self.deactivate_xdp_fast_path().await?;
        let reporter = tokio::spawn(report(Arc::downgrade(&fork)));
        *fork.reporter.lock().expect("reporter") = Some(reporter);
        self.forks_slot()
            .write()
            .expect("forks")
            .push(Arc::clone(&fork));
        tracing::info!(
            call_id = %self.call_id().0,
            fork = id,
            leg = leg.as_str(),
            port = ports.rtp_port,
            "Fork added"
        );
        Ok((id, ports))
    }

    /// Where fork `id` sends, and with which keys. Called again it moves
    /// the fork (a receiver's re-INVITE); the stream goes on.
    pub fn connect_fork(&self, id: ForkId, target: ForkTarget) -> Result<()> {
        let fork = self.fork(id)?;
        if target.clock_rate == 0 {
            return Err(ForgeError::InvalidConfig(
                "a fork's clock rate is not zero".into(),
            ));
        }
        {
            let mut srtp = fork.srtp.lock().expect("fork srtp");
            match &target.srtp {
                Some(key) => srtp.set_local_key(key.clone()),
                None => *srtp = SrtpContext::new(),
            }
        }
        fork.state.lock().expect("fork state").target = Some(target);
        Ok(())
    }

    /// Stop sending on fork `id` until [`MediaSession::resume_fork`]: a
    /// recording paused. Time goes on, so the resumed audio lands where it
    /// was spoken.
    pub fn pause_fork(&self, id: ForkId) -> Result<()> {
        self.fork(id)?.state.lock().expect("fork state").paused = true;
        Ok(())
    }

    /// Send on fork `id` again after [`MediaSession::pause_fork`].
    pub fn resume_fork(&self, id: ForkId) -> Result<()> {
        let fork = self.fork(id)?;
        let mut state = fork.state.lock().expect("fork state");
        state.paused = false;
        state.out.restart = true;
        Ok(())
    }

    /// What fork `id` has sent.
    pub fn fork_stats(&self, id: ForkId) -> Result<ForkStats> {
        Ok(self.fork(id)?.stats())
    }

    /// Fork `id`'s port pair.
    pub fn fork_ports(&self, id: ForkId) -> Result<PortPair> {
        Ok(self.fork(id)?.ports)
    }

    /// Remove fork `id`: its port pair goes back to the pool.
    pub async fn remove_fork(&self, id: ForkId) -> Result<()> {
        let removed = {
            let mut forks = self.forks_slot().write().expect("forks");
            let at = forks.iter().position(|f| f.id == id);
            at.map(|i| forks.remove(i))
        };
        let Some(fork) = removed else {
            return Err(ForgeError::ParticipantNotFound(format!("no fork {id}")));
        };
        Self::release_fork(self, fork).await;
        Ok(())
    }

    /// Remove every fork, as the session ends.
    pub(crate) async fn remove_forks(&self) {
        let forks: Vec<_> = self
            .forks_slot()
            .write()
            .expect("forks")
            .drain(..)
            .collect();
        for fork in forks {
            Self::release_fork(self, fork).await;
        }
    }

    async fn release_fork(&self, fork: Arc<Fork>) {
        if let Some(task) = fork.reporter.lock().expect("reporter").take() {
            task.abort();
        }
        self.port_pool().deallocate(fork.ports).await;
        tracing::info!(call_id = %self.call_id().0, fork = fork.id, "Fork removed");
    }

    fn fork(&self, id: ForkId) -> Result<Arc<Fork>> {
        self.forks_slot()
            .read()
            .expect("forks")
            .iter()
            .find(|f| f.id == id)
            .cloned()
            .ok_or_else(|| ForgeError::ParticipantNotFound(format!("no fork {id}")))
    }

    /// A packet `leg` sent, as it arrived and decrypted, for its forks.
    pub(crate) fn feed_forks(&self, leg: ParticipantLabel, packet: &RtpPacket) {
        let forks = self.forks_slot().read().expect("forks");
        for fork in forks.iter().filter(|f| f.leg == leg) {
            fork.send(packet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: u32 = 8000;

    #[test]
    fn the_fork_s_stream_keeps_the_leg_s_gaps_and_its_own_ssrc() {
        let mut r = Rewriter::new();
        let t0 = Instant::now();
        let (s1, ts1, m1) = r.rewrite(111, 1000, 50_000, RATE, t0);
        assert!(m1, "the first packet marks a new run");
        let (s2, ts2, m2) = r.rewrite(111, 1001, 50_160, RATE, t0);
        assert_eq!(
            (s2, ts2, m2),
            (s1.wrapping_add(1), ts1.wrapping_add(160), false)
        );
        // Two lost: the fork's gap is the leg's.
        let (s3, ts3, _) = r.rewrite(111, 1004, 50_640, RATE, t0);
        assert_eq!(s3, s2.wrapping_add(3));
        assert_eq!(ts3, ts1.wrapping_add(640));
    }

    #[test]
    fn a_new_stream_on_the_leg_goes_on_where_the_last_ended() {
        let mut r = Rewriter::new();
        let t0 = Instant::now();
        let (s1, ts1, _) = r.rewrite(111, 1000, 50_000, RATE, t0);
        // A transfer: another phone, another SSRC and numbering, 1 s on.
        let (s2, ts2, m2) = r.rewrite(222, 7, 3, RATE, t0 + Duration::from_secs(1));
        assert!(m2);
        assert_eq!(s2, s1.wrapping_add(1), "no jump in sequence");
        assert_eq!(ts2, ts1.wrapping_add(RATE), "a second later in time");
        let (s3, ts3, m3) = r.rewrite(222, 8, 163, RATE, t0 + Duration::from_secs(1));
        assert_eq!(
            (s3, ts3, m3),
            (s2.wrapping_add(1), ts2.wrapping_add(160), false)
        );
    }

    #[test]
    fn a_late_packet_keeps_its_place() {
        let mut r = Rewriter::new();
        let t0 = Instant::now();
        let (s10, ts10, _) = r.rewrite(111, 10, 1600, RATE, t0);
        let (s12, ts12, _) = r.rewrite(111, 12, 1920, RATE, t0);
        let (s11, ts11, m11) = r.rewrite(111, 11, 1760, RATE, t0);
        assert!(!m11, "reordering is not a new run");
        assert_eq!((s11, ts11), (s10.wrapping_add(1), ts10.wrapping_add(160)));
        let (s13, ts13, _) = r.rewrite(111, 13, 2080, RATE, t0);
        assert_eq!(
            (s13, ts13),
            (s12.wrapping_add(1), ts12.wrapping_add(160)),
            "nothing moved on"
        );
    }

    #[test]
    fn a_far_step_either_way_is_a_new_run_not_loss() {
        let mut r = Rewriter::new();
        let t0 = Instant::now();
        let (s1, _, _) = r.rewrite(111, 1000, 0, RATE, t0);
        let (s2, _, m2) = r.rewrite(111, 500, 0, RATE, t0);
        assert!(m2);
        assert_eq!(s2, s1.wrapping_add(1));
        let (s3, _, m3) = r.rewrite(111, 60_000, 0, RATE, t0);
        assert!(m3);
        assert_eq!(s3, s2.wrapping_add(1));
    }

    #[test]
    fn sequence_numbers_wrap() {
        let mut r = Rewriter::new();
        let t0 = Instant::now();
        let (s1, _, _) = r.rewrite(111, 65_535, 0, RATE, t0);
        let (s2, _, m2) = r.rewrite(111, 0, 160, RATE, t0);
        assert!(!m2, "a wrap is the same run");
        assert_eq!(s2, s1.wrapping_add(1));
    }
}
