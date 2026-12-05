use crate::exporter::{Destination, ExportSocket, NetflowTarget};
use crate::opts::RsoftflowdArgs;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};

/// Create the export targets and sockets.
///
/// Original: netsock.c (`connsock()`), softflowd.c target setup, `parse_hostports()` (`options.c`),
/// `connect_ntopng()` (`ntopng.c`) and `connect_ntopng_destinations()` (`daemon_setup.c`).  A ZeroMQ
/// socket is closed when its `ExportSocket` is dropped (`close_ntopng()` in C).
pub fn setup_export_targets(
    args: &RsoftflowdArgs,
    targets: &mut NetflowTarget,
    is_ntopng: bool,
    exporter_addrs: &[SocketAddr],
) {
    if let Some(ref col_str) = args.collector {
        for addr_str in col_str.split(',') {
            let addr_str = addr_str.trim();
            if addr_str.is_empty() {
                continue;
            }
            if is_ntopng {
                #[cfg(feature = "ntopng")]
                {
                    match zmq::Context::new() {
                        context => match context.socket(zmq::PUB) {
                            Ok(socket) => {
                                let connect_str = format!("tcp://{}", addr_str);
                                log::info!("Connecting ZMQ socket '{}'", connect_str);
                                if let Err(e) = socket.connect(&connect_str) {
                                    log::error!(
                                        "Failed to connect ZMQ socket {}: {}",
                                        connect_str,
                                        e
                                    );
                                    std::process::exit(1);
                                }
                                targets.destinations.push(Destination {
                                    socket: ExportSocket::Zmq { context, socket },
                                    arg: addr_str.to_string(),
                                });
                            }
                            Err(e) => {
                                log::error!("Failed to create ZMQ socket: {}", e);
                                std::process::exit(1);
                            }
                        },
                    }
                }
                #[cfg(not(feature = "ntopng"))]
                {
                    eprintln!("ntopng export not enabled\n");
                    std::process::exit(1);
                }
            } else {
                match addr_str.to_socket_addrs() {
                    Ok(mut addrs) => {
                        if let Some(socket_addr) = addrs.next() {
                            let socket = match connsock(
                                socket_addr,
                                &args.transport_protocol,
                                args.hoplimit,
                                args.send_interface.as_deref(),
                                exporter_addrs,
                            ) {
                                Ok(socket) => socket,
                                Err(message) => {
                                    eprintln!("{message}");
                                    std::process::exit(1);
                                }
                            };
                            targets.destinations.push(Destination {
                                socket,
                                arg: addr_str.to_string(),
                            });
                        }
                    }
                    Err(e) => {
                        log::error!("Failed to resolve collector address {}: {}", addr_str, e);
                        std::process::exit(1);
                    }
                }
            }
        }
    }
}

/// The text of an error as `strerror()` gives it, without "(os error N)".
fn error_text(e: &std::io::Error) -> String {
    let text = e.to_string();
    text.split(" (os error").next().unwrap_or(&text).to_string()
}

/// Creates the socket to one collector and connects it: UDP, TCP or SCTP (`-P`), to an IPv4 or
/// an IPv6 address.  An error is the text that C writes before it exits with 1.
///
/// Original: netsock.c (`connsock()`).  The order is the one of C: `socket()`, the bind to an
/// address of `-e`, `connect()`, then the TTL (`-L`).  The first address of `-e` that can be bound
/// is the source of the datagrams; when none can, the socket is used as it is, as in C.  A multicast destination gets the TTL 1 without `-L`.
fn connsock(
    addr: SocketAddr,
    protocol: &str,
    hoplimit: Option<i32>,
    send_interface: Option<&str>,
    exporter_addrs: &[SocketAddr],
) -> Result<ExportSocket, String> {
    let (ty, proto) = match protocol.to_lowercase().as_str() {
        "tcp" => (Type::STREAM, Protocol::TCP),
        "sctp" => (Type::STREAM, Protocol::from(libc::IPPROTO_SCTP)),
        _ => (Type::DGRAM, Protocol::UDP),
    };
    let socket = Socket::new(Domain::for_address(addr), ty, Some(proto))
        .map_err(|e| format!("socket() error: {}", error_text(&e)))?;

    for exporter in exporter_addrs {
        if socket.bind(&(*exporter).into()).is_ok() {
            break;
        }
    }

    // Bind to a specific device if requested (Linux only)
    #[cfg(target_os = "linux")]
    if proto == Protocol::UDP
        && let Some(send_if) = send_interface
        && let Err(e) = socket.bind_device(Some(send_if.as_bytes()))
    {
        return Err(format!("Failed to bind to interface {send_if}: {e}"));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = send_interface;

    socket
        .connect(&addr.into())
        .map_err(|e| format!("connect() error: {}", error_text(&e)))?;

    // -L also sets the TTL (hop limit) to a unicast host; the kernel refuses 0 there, which is no
    // error.  A multicast destination gets 1 without -L.
    let multicast = match addr {
        SocketAddr::V4(a) => {
            if let Some(hl) = hoplimit {
                let _ = socket.set_ttl_v4(hl as u32);
            }
            a.ip().is_multicast()
        }
        SocketAddr::V6(a) => {
            if let Some(hl) = hoplimit {
                let _ = socket.set_unicast_hops_v6(hl as u32);
            }
            a.ip().is_multicast()
        }
    };
    let hoplimit = hoplimit.or(if multicast { Some(1) } else { None });
    if let Some(hl) = hoplimit {
        let (name, result) = match addr {
            SocketAddr::V4(_) => ("IP_MULTICAST_TTL", socket.set_multicast_ttl_v4(hl as u32)),
            SocketAddr::V6(_) => (
                "IPV6_MULTICAST_HOPS",
                socket.set_multicast_hops_v6(hl as u32),
            ),
        };
        if let Err(e) = result {
            return Err(format!("setsockopt({name}, {hl}): {}", error_text(&e)));
        }
    }

    Ok(if ty == Type::DGRAM {
        ExportSocket::Udp(UdpSocket::from(socket))
    } else {
        // SCTP (one-to-one style) is a stream socket as TCP is, and a send() keeps the message.
        ExportSocket::Tcp(TcpStream::from(socket))
    })
}

/// Creates the UDP socket that receives PSAMP (`-R`), bound to a port on all IPv4 addresses.
///
/// As C does, a failure is written and the program exits with 1.
///
/// Original: netsock.c (`recvsock()`)
pub fn recvsock(port: u16) -> UdpSocket {
    match UdpSocket::bind(("0.0.0.0", port)) {
        Ok(socket) => socket,
        Err(e) => {
            // The text of errno, without "(os error N)".
            let text = e.to_string();
            let text = text.split(" (os error").next().unwrap_or(&text);
            eprintln!("bind to UDP port {port} failed: {text}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    // C: `./softflowd -r FILE -n 127.0.0.1:PORT -P tcp` writes "connect() error: Connection
    // refused" and exits with 1 when nothing listens; the same text here.
    #[test]
    fn connsock_tcp_connects_and_a_refusal_has_the_text_of_c() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(matches!(
            connsock(addr, "TCP", None, None, &[]),
            Ok(ExportSocket::Tcp(_))
        ));
        drop(listener);
        match connsock(addr, "tcp", None, None, &[]) {
            Err(message) => assert_eq!(message, "connect() error: Connection refused"),
            Ok(_) => panic!("a closed port was connected"),
        }
    }

    // C: `-e` is the source of the datagrams.  The first address that can be bound is taken; one of
    // the other family is skipped, and when none can be bound the socket is used as it is.
    #[test]
    fn connsock_binds_the_first_exporter_address_that_works() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = receiver.local_addr().unwrap();
        let exporters: Vec<SocketAddr> =
            vec!["[::1]:0".parse().unwrap(), "127.0.0.2:0".parse().unwrap()];
        let Ok(ExportSocket::Udp(socket)) = connsock(addr, "udp", None, None, &exporters) else {
            panic!("no UDP socket");
        };
        socket.send(b"x").unwrap();
        let mut buf = [0u8; 4];
        let (_, from) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(from.ip().to_string(), "127.0.0.2");
    }

    #[test]
    fn connsock_goes_on_when_no_exporter_address_can_be_bound() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let exporters: Vec<SocketAddr> = vec!["192.0.2.1:0".parse().unwrap()];
        assert!(matches!(
            connsock(addr, "udp", None, None, &exporters),
            Ok(ExportSocket::Udp(_))
        ));
    }

    #[test]
    fn connsock_udp_needs_no_listener() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(matches!(
            connsock(addr, "udp", Some(7), None, &[]),
            Ok(ExportSocket::Udp(_))
        ));
    }

    // C: `-P sctp` is a stream socket of the protocol 132; without SCTP in the kernel C writes
    // "socket() error: Protocol not supported" and exits with 1. It is never UDP.
    #[test]
    fn connsock_sctp_is_never_udp() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        match connsock(addr, "sctp", None, None, &[]) {
            Ok(socket) => assert!(matches!(socket, ExportSocket::Tcp(_))),
            Err(message) => assert!(
                message.starts_with("socket() error: ") || message.starts_with("connect() error: "),
                "{message}"
            ),
        }
    }

    // C: an IPv6 destination is an IPv6 socket (the machine may have no IPv6: "socket() error").
    #[test]
    fn connsock_ipv6_makes_an_ipv6_socket() {
        let addr: SocketAddr = "[::1]:9".parse().unwrap();
        match connsock(addr, "udp", None, None, &[]) {
            Ok(socket) => assert!(matches!(socket, ExportSocket::Udp(_))),
            Err(message) => assert!(message.starts_with("socket() error: "), "{message}"),
        }
    }
}
