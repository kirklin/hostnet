//! Options of a socket that decide which way its packets go and how its connection behaves.
//!
//! Every function takes any socket by reference: one of the standard library, of a runtime,
//! or of `socket2`.

use std::io;
use std::time::Duration;

use socket2::SockRef;

use crate::Family;
use crate::sys::socket as sys;

/// A socket as the system hands it out: a descriptor on Unix, a socket handle on Windows.
#[cfg(unix)]
pub trait Handle: std::os::fd::AsFd {}
#[cfg(unix)]
impl<T: std::os::fd::AsFd> Handle for T {}

/// A socket as the system hands it out: a descriptor on Unix, a socket handle on Windows.
#[cfg(windows)]
pub trait Handle: std::os::windows::io::AsSocket {}
#[cfg(windows)]
impl<T: std::os::windows::io::AsSocket> Handle for T {}

/// Has what a socket sends leave through one interface, whatever the routes of the host say:
/// the system looks only at routes through that interface. With the index 0, the socket is
/// free again.
///
/// A TCP socket is bound before it connects. A UDP socket may be bound again at any time, as
/// when the default route moves to another interface.
///
/// On Linux and Android a process without the privilege to open raw sockets binds a socket
/// that is free, once: binding it again, or freeing it, is refused. Linux before 5.7 refuses
/// such a process every binding.
pub fn bind_link(socket: &impl Handle, index: u32) -> io::Result<()> {
    sys::bind_link(socket, index)
}

/// What keeps a socket of an Android application out of the interface the application made.
#[cfg(target_os = "android")]
type Protector = dyn Fn(std::os::fd::BorrowedFd<'_>) -> io::Result<()> + Send + Sync;

#[cfg(target_os = "android")]
static PROTECTOR: std::sync::RwLock<Option<std::sync::Arc<Protector>>> = std::sync::RwLock::new(None);

/// Gives [`protect`] what keeps a socket out of the interface an application of Android made
/// through the system's service: the `protect` call of that service, which only the system's
/// frameworks reach. With `None`, nothing protects a socket any more.
#[cfg(target_os = "android")]
pub fn set_protector(protector: Option<impl Fn(std::os::fd::BorrowedFd<'_>) -> io::Result<()> + Send + Sync + 'static>) {
    let protector = protector.map(|protector| std::sync::Arc::new(protector) as std::sync::Arc<Protector>);
    *PROTECTOR.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = protector;
}

/// Keeps a socket of an Android application out of the interface the application made
/// through the system's service, by what [`set_protector`] was given. A program that is root
/// installs a [`Divert`](crate::Divert) of its own, and sets its sockets apart with that.
#[cfg(target_os = "android")]
pub fn protect(socket: &impl Handle) -> io::Result<()> {
    let protector = PROTECTOR.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
    match protector {
        Some(protector) => protector(std::os::fd::AsFd::as_fd(socket)),
        None => Err(io::Error::new(io::ErrorKind::Unsupported, "nothing was given that protects the sockets of this application")),
    }
}

/// The index of the interface a socket was bound to with [`bind_link`], or 0 for a socket
/// that is free.
pub fn bound_link(socket: &impl Handle) -> io::Result<u32> {
    sys::bound_link(socket)
}

/// The family of the addresses a socket was made for.
pub fn family(socket: &impl Handle) -> io::Result<Family> {
    sys::family(socket)
}

/// Gives the packets of a socket a mark, which policy rules and packet filters match.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_mark(socket: &impl Handle, mark: u32) -> io::Result<()> {
    SockRef::from(socket).set_mark(mark)
}

/// The mark of the packets of a socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mark(socket: &impl Handle) -> io::Result<u32> {
    SockRef::from(socket).mark()
}

/// Has the packets of a socket looked up in one routing table of the host: a FIB of FreeBSD,
/// a routing table of OpenBSD. To be called before the socket connects or sends, and on
/// OpenBSD before it is bound to an address: a socket that has a port keeps its table.
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
pub fn set_table(socket: &impl Handle, table: u32) -> io::Result<()> {
    sys::set_table(socket, table)
}

/// The routing table the packets of a socket are looked up in. FreeBSD tells it from 14.3 on;
/// an earlier one says [`io::ErrorKind::Unsupported`].
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
pub fn table(socket: &impl Handle) -> io::Result<u32> {
    sys::table(socket)
}

/// How a TCP connection that carries nothing checks that its peer is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
    /// How long the connection carries nothing before the first probe.
    pub idle: Duration,
    /// How long after a probe without an answer the next one follows.
    pub interval: Duration,
    /// How many probes without an answer end the connection.
    pub count: u32,
}

/// Turns the probes of an idle TCP connection on, as `keepalive` says, or off. Systems count
/// in seconds: a part of a second counts as a whole one.
pub fn set_keepalive(socket: &impl Handle, keepalive: Option<Keepalive>) -> io::Result<()> {
    let socket = SockRef::from(socket);
    let Some(keepalive) = keepalive else {
        return socket.set_keepalive(false);
    };
    let seconds = |time: Duration| Duration::from_secs(time.as_secs() + u64::from(time.subsec_nanos() > 0)).max(Duration::from_secs(1));
    socket.set_tcp_keepalive(&sys::keepalive(seconds(keepalive.idle), seconds(keepalive.interval), keepalive.count))
}

/// Has a listening TCP socket accept data that arrives with the first packet of a
/// connection, from peers that connected before, for up to `queue` connections that have
/// not finished opening.
pub fn set_fast_open(socket: &impl Handle, queue: u32) -> io::Result<()> {
    sys::set_fast_open(socket, queue)
}

/// Has a TCP socket open its connection with the first data that is written to it: `connect`
/// returns at once, and the first packet carries the data to a peer that the host connected
/// to before.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_fast_open_connect(socket: &impl Handle, on: bool) -> io::Result<()> {
    sys::set_fast_open_connect(socket, on)
}

/// A TCP socket that uses several paths to its peer at once where both ends can, and is an
/// ordinary TCP socket where the host cannot.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn multipath(family: Family) -> io::Result<socket2::Socket> {
    sys::multipath(family)
}

/// Whether a connection uses several paths: false for one that was made to and fell back to
/// ordinary TCP because its peer cannot.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn is_multipath(socket: &impl Handle) -> io::Result<bool> {
    sys::is_multipath(socket)
}

/// Lets a socket take and send packets for addresses that are not the host's: a listener
/// accepts the connections a packet filter hands it as they were addressed, and a socket may
/// be bound to any address.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_transparent(socket: &impl Handle, on: bool) -> io::Result<()> {
    sys::set_transparent(socket, on)
}

/// Where a connection was going before a packet filter redirected it to this host: the
/// address its first packet was sent to.
///
/// Linux and Android keep the address with the connection. On macOS, FreeBSD and OpenBSD the
/// packet filter is asked through its device, `/dev/pf`, which takes the privilege to open
/// it; a connection the filter did not redirect is [`io::ErrorKind::NotFound`] there.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
pub fn original_destination(socket: &impl Handle) -> io::Result<std::net::SocketAddr> {
    sys::original_destination(socket)
}

/// Has the system keep, with each datagram a UDP socket receives, the address the datagram
/// was sent to, which [`recv_from_to`] returns: for a socket that takes the datagrams of
/// other addresses than the host's, as one that [`set_transparent`] was called for does.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_recv_destination(socket: &impl Handle, on: bool) -> io::Result<()> {
    sys::set_recv_destination(socket, on)
}

/// Receives a datagram from a socket that [`set_recv_destination`] was called for: how many
/// bytes it has, who sent it, and where it was going. A socket that does not wait returns
/// `WouldBlock` when it has none, as its other ways of receiving do.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn recv_from_to(socket: &impl Handle, buffer: &mut [u8]) -> io::Result<(usize, std::net::SocketAddr, std::net::SocketAddr)> {
    sys::recv_from_to(socket, buffer)
}

/// Connects a TCP socket in the way that lets the first data written to it travel in the
/// first packet of the connection, to a peer that the host connected to before and that
/// takes such data: the connection opens with that first write.
///
/// On FreeBSD the same is done with [`set_fast_open`] on the socket and a first `sendto`
/// that names the peer. Windows takes the data with the call that connects: see
/// `connect_with`.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub fn connect_fast_open(socket: &impl Handle, to: std::net::SocketAddr) -> io::Result<()> {
    sys::connect_fast_open(socket, to)
}

/// Connects a TCP socket of Windows and hands the system the first data of the connection
/// with the same call, so that the first packet carries it to a peer that the host connected
/// to before and that takes such data. Returns how much of the data the system took.
///
/// The call waits until the connection is open or has failed, whether the socket waits or
/// not, and a runtime that owns the socket is told nothing of it. A socket that has no
/// address yet is given one.
#[cfg(windows)]
pub fn connect_with(socket: &impl Handle, to: std::net::SocketAddr, first: &[u8]) -> io::Result<usize> {
    sys::connect_with(socket, to, first)
}

/// Sets the class of service that routers on the way see in the packets of a socket: the six
/// bits of the differentiated services field.
///
/// Windows marks the packets of a flow, which a socket joins once it is connected, and only
/// for a program that is allowed to change the settings of the network. It marks the packets
/// of IPv6 from Windows 11 25H2 on; before, as on Windows Server 2022 and 2025, a socket of
/// IPv6 says [`io::ErrorKind::Unsupported`].
pub fn set_dscp(socket: &impl Handle, dscp: u8) -> io::Result<()> {
    if dscp > 63 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a class of service has six bits"));
    }
    #[cfg(windows)]
    return sys::set_dscp(socket, dscp);
    #[cfg(unix)]
    set_field(socket, dscp)
}

/// Writes the class of service into the field of each family that a socket of Unix has for
/// it.
#[cfg(unix)]
fn set_field(socket: &impl Handle, dscp: u8) -> io::Result<()> {
    let options = SockRef::from(socket);
    // The two bits below the class are the congestion notification, which stays the system's.
    let field = u32::from(dscp) << 2;
    match sys::family(socket)? {
        Family::V4 => options.set_tos_v4(field),
        Family::V6 => {
            let class = field as libc::c_int;
            // SAFETY: the value is readable for its size.
            let set = unsafe {
                libc::setsockopt(
                    std::os::fd::AsRawFd::as_raw_fd(&std::os::fd::AsFd::as_fd(socket)),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&raw const class).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if set != 0 {
                return Err(io::Error::last_os_error());
            }
            // On Linux a socket of IPv6 that carries IPv4 too marks those packets with the
            // other option; the other systems take that option from no socket of IPv6.
            if cfg!(any(target_os = "linux", target_os = "android")) && !options.only_v6()? {
                options.set_tos_v4(field)?;
            }
            Ok(())
        }
    }
}
