use crate::common::{Flow, FlowTrackParameters, TimeVal};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};

pub mod export;
pub mod export_common;
#[cfg(feature = "ntopng")]
pub mod ntopng;
pub mod psamp;

pub use export::{
    send_flows, send_ipfix, send_ipfix_bi, send_netflow_v1, send_netflow_v5, send_netflow_v9,
};
pub use export_common::ipfix_resend_template as resend_template;
#[cfg(feature = "ntopng")]
pub use ntopng::send_ntopng;

pub enum ExportSocket {
    Udp(UdpSocket),
    Tcp(TcpStream),
    #[cfg(feature = "ntopng")]
    Zmq {
        context: zmq::Context,
        socket: zmq::Socket,
    },
}

impl ExportSocket {
    pub fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ExportSocket::Udp(s) => s.send(buf),
            ExportSocket::Tcp(s) => {
                use std::io::Write;
                let mut s_ref = s;
                s_ref.write_all(buf)?;
                Ok(buf.len())
            }
            #[cfg(feature = "ntopng")]
            ExportSocket::Zmq { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "Zmq socket does not support standard send",
            )),
        }
    }
}

impl AsRawFd for ExportSocket {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            ExportSocket::Udp(s) => s.as_raw_fd(),
            ExportSocket::Tcp(s) => s.as_raw_fd(),
            #[cfg(feature = "ntopng")]
            ExportSocket::Zmq { socket, .. } => socket.as_raw_fd(),
        }
    }
}

pub struct Destination {
    pub socket: ExportSocket,
    pub arg: String,
}

pub struct NetflowTarget {
    pub destinations: Vec<Destination>,
    pub version: u32,
    pub is_loadbalance: bool,
}

/// The number of export packets sent so far, as the `static` counter of
/// `send_multi_destinations()` in `sender.c`: with `-l` it chooses the destination of the next
/// packet, so it is one counter for the whole program, not one for each call.
static PACKETS_SENT: AtomicU64 = AtomicU64::new(0);

impl NetflowTarget {
    /// Sends the packet to every destination, or with `-l` to the next one in turn.
    ///
    /// Original: `send_multi_destinations()` in `sender.c`.
    pub fn send_multi_destinations(&self, packet: &[u8]) -> std::io::Result<()> {
        self.send_packet(packet, self.is_loadbalance)
    }

    /// Sends the packet to every destination also with `-l`: the template packet that C sends
    /// alone (`export_common.c`, `send_multi_destinations()` with `is_loadbalance` 0).
    pub fn send_to_every_destination(&self, packet: &[u8]) -> std::io::Result<()> {
        self.send_packet(packet, false)
    }

    fn send_packet(&self, packet: &[u8], loadbalance: bool) -> std::io::Result<()> {
        if self.destinations.is_empty() {
            return Ok(());
        }

        if loadbalance {
            let sent = PACKETS_SENT.load(Ordering::Relaxed);
            let idx = (sent % self.destinations.len() as u64) as usize;
            self.destinations[idx].socket.send(packet)?;
        } else {
            for dest in &self.destinations {
                // Clear errors on the socket if any, similar to getsockopt(SO_ERROR)
                let _ = dest.socket.send(packet);
            }
        }
        PACKETS_SENT.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

pub struct SendParameter<'a> {
    pub flows: &'a [&'a Flow],
    pub target: &'a NetflowTarget,
    pub ifidx: u16,
    pub param: &'a mut FlowTrackParameters,
    pub verbose: bool,
}

pub fn get_active_now(param: &FlowTrackParameters) -> TimeVal {
    if param.adjust_time {
        param.last_packet_time
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        TimeVal {
            tv_sec: now.as_secs() as i64,
            tv_usec: now.subsec_micros() as i32,
        }
    }
}
