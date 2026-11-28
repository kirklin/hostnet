//! Tests on the settings of the host itself. Those that change them need the privilege to do
//! so and are ignored by default: `cargo test -- --ignored --test-threads=1` as root, or one
//! of the scripts in `scripts/`.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use hostnet::links::{self, Address, Kind, Link};
use hostnet::routes::{self, Route};
use hostnet::{Change, Divert, Family, Monitor, Protocol, Watched, Watcher, resolvers, socket};
use xtun::Tun;

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Whether the system is Linux, which Android is too.
const LINUX: bool = cfg!(any(target_os = "linux", target_os = "android"));
/// Whether the system brings an interface up and down as an interface. On Windows an adapter
/// is enabled and disabled as a device.
const DOWN: bool = cfg!(not(windows));

/// The version of the kernel of Linux or Android, as its first two numbers.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn kernel() -> (u32, u32) {
    // SAFETY: the structure is plain data, which the call fills.
    let mut named: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: the structure is writable.
    assert_eq!(unsafe { libc::uname(&mut named) }, 0);
    // SAFETY: the call ends the release with a NUL.
    let release = unsafe { std::ffi::CStr::from_ptr(named.release.as_ptr()) }.to_string_lossy().into_owned();
    let mut numbers = release.split(|character: char| !character.is_ascii_digit()).map(|number| number.parse::<u32>().unwrap_or(0));
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}

/// Whether the kernel keeps every condition of a rule: Linux before 4.17 knows neither the
/// protocol, nor the ports, nor the origin of one.
fn rules_whole() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return kernel() >= (4, 17);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    true
}

/// What `builder` installs. A Linux whose rules come without their origin refuses every
/// installation, which is checked there in its place.
fn installed(builder: hostnet::DivertBuilder) -> Option<Divert> {
    if rules_whole() {
        return Some(builder.install().unwrap());
    }
    let refused = builder.install().err().expect("a refusal by a kernel that keeps no origin of a rule");
    assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{refused}");
    None
}

/// A TUN device with an IPv4 and an IPv6 address, named per test where the system takes names.
fn tun(name: &str, v4: &str, v6: &str) -> xtun::Device<xtun::Ip> {
    let builder = Tun::builder().address(net(v4)).address(net(v6));
    let builder = if LINUX || cfg!(windows) { builder.name(name) } else { builder };
    // On Windows the interface is a Wintun adapter, with the `wintun.dll` the environment
    // points at.
    #[cfg(windows)]
    let builder = builder.wintun(std::env::var_os("XTUN_WINTUN").expect("XTUN_WINTUN names wintun.dll"));
    builder.build().expect("an interface: these tests run as root").0
}

/// Reads changes until one makes `wanted` of it, and returns what `wanted` made.
fn await_change<T: Watched + std::fmt::Debug, R>(watcher: &mut Watcher<T>, what: &str, mut wanted: impl FnMut(Change<T>) -> Option<R>) -> R {
    let start = Instant::now();
    let mut seen = Vec::new();
    loop {
        match watcher.try_next().unwrap() {
            Some(change) => {
                seen.push(format!("{change:?}"));
                if let Some(found) = wanted(change) {
                    return found;
                }
            }
            None => {
                assert!(start.elapsed() < Duration::from_secs(10), "no change told of {what}; changes seen: {seen:#?}");
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

fn has(link: &Link, address: &str) -> bool {
    link.addresses.iter().any(|other| other.net == net(address))
}

#[test]
fn the_loopback_is_listed() {
    let all = links::list().unwrap();
    let loopback = all.iter().find(|link| link.kind == Kind::Loopback).expect("a loopback interface");
    assert!(loopback.up && loopback.running, "{loopback:?}");
    assert!(has(loopback, "127.0.0.1/8"), "{loopback:?}");
    assert!(loopback.mtu > 0);
    assert_eq!(links::get(loopback.index).unwrap(), *loopback);
    assert_eq!(links::named(&loopback.name).unwrap(), *loopback);
    assert!(all.windows(2).all(|pair| pair[0].index < pair[1].index));
}

#[test]
fn a_link_that_is_not_there_is_not_found() {
    assert_eq!(links::named("no-such-link").unwrap_err().kind(), io::ErrorKind::NotFound);
    assert!(links::get(987_654).is_err());
}

#[test]
fn the_way_to_the_host_itself_is_found() {
    let route = routes::lookup(ip("127.0.0.1")).unwrap();
    let loopback = links::list().unwrap().into_iter().find(|link| link.kind == Kind::Loopback).unwrap();
    assert_eq!(route.link, Some(loopback.index), "{route:?}");
    assert!(route.destination.contains(&ip("127.0.0.1")), "{route:?}");
}

#[test]
#[ignore = "creates an interface"]
fn a_new_interface_is_listed_with_what_it_was_given() {
    let device = tun("hostnet-list", "10.97.1.1/24", "fd97:1::1/64");
    device.set_mtu(1380).unwrap();
    // The system may still be checking that the addresses it gave the new interface are its
    // own; the link is compared with the list once it is done.
    let start = Instant::now();
    let link = loop {
        let link = links::get(device.index()).unwrap();
        if !link.addresses.iter().any(|address| address.tentative) {
            break link;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{link:?}");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(link.name, device.name().unwrap());
    assert_eq!(link.kind, Kind::Ip);
    assert_eq!(link.mtu, 1380);
    assert!(link.up, "{link:?}");
    assert!(link.hardware_address.is_empty(), "{link:?}");
    assert!(has(&link, "10.97.1.1/24") && has(&link, "fd97:1::1/64"), "{link:?}");
    assert_eq!(link.address(Family::V4), Some(ip("10.97.1.1")));
    assert_eq!(link.address(Family::V6), Some(ip("fd97:1::1")));
    assert_eq!(links::named(&link.name).unwrap().index, link.index);
    let listed = links::list().unwrap();
    assert!(listed.contains(&link), "{link:?} is not in {listed:?}");
}

#[test]
#[ignore = "creates an interface"]
fn an_interface_is_changed() {
    let device = tun("hostnet-change", "10.97.2.1/24", "fd97:2::1/64");
    let index = device.index();
    links::set_mtu(index, 1300).unwrap();
    assert_eq!(links::get(index).unwrap().mtu, 1300);
    if DOWN {
        links::set_up(index, false).unwrap();
        assert!(!links::get(index).unwrap().up);
        links::set_up(index, true).unwrap();
        assert!(links::get(index).unwrap().up);
    } else {
        assert_eq!(links::set_up(index, false).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    links::add_address(index, &Address::new(net("10.97.3.1/24"))).unwrap();
    links::add_address(index, &Address::new(net("fd97:3::1/64"))).unwrap();
    let link = links::get(index).unwrap();
    assert!(has(&link, "10.97.3.1/24") && has(&link, "fd97:3::1/64"), "{link:?}");
    let again = links::add_address(index, &Address::new(net("10.97.3.1/24"))).unwrap_err();
    assert_eq!(again.kind(), io::ErrorKind::AlreadyExists, "{again}");
    links::remove_address(index, net("10.97.3.1/24")).unwrap();
    links::remove_address(index, net("fd97:3::1/64")).unwrap();
    let link = links::get(index).unwrap();
    assert!(!has(&link, "10.97.3.1/24") && !has(&link, "fd97:3::1/64"), "{link:?}");
    assert!(has(&link, "10.97.2.1/24"), "{link:?}");
}

#[test]
#[ignore = "creates an interface"]
fn changes_of_interfaces_are_told() {
    let mut watcher = links::watch().unwrap();
    let before = watcher.snapshot();
    assert_eq!(before, links::list().unwrap());

    let device = tun("hostnet-watch", "10.97.4.1/24", "fd97:4::1/64");
    let index = device.index();
    await_change(&mut watcher, "the new interface", |change| match change {
        Change::Added(link) if link.index == index => Some(()),
        _ => None,
    });
    // The addresses come with the interface or as a change of it.
    let start = Instant::now();
    while !watcher.snapshot().iter().any(|link| link.index == index && has(link, "10.97.4.1/24") && has(link, "fd97:4::1/64")) {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", watcher.snapshot());
        std::thread::sleep(Duration::from_millis(2));
    }
    while watcher.try_next().unwrap().is_some() {}

    links::add_address(index, &Address::new(net("10.97.5.1/24"))).unwrap();
    let (old, new) = await_change(&mut watcher, "the new address", |change| match change {
        Change::Changed { old, new } if new.index == index && has(&new, "10.97.5.1/24") => Some((old, new)),
        _ => None,
    });
    assert!(!has(&old, "10.97.5.1/24"), "{old:?}");
    assert!(has(&new, "10.97.4.1/24"), "{new:?}");

    if DOWN {
        links::set_up(index, false).unwrap();
        await_change(&mut watcher, "the interface that went down", |change| match change {
            Change::Changed { old, new } if new.index == index && old.up && !new.up => Some(()),
            _ => None,
        });
    }

    drop(device);
    let gone = await_change(&mut watcher, "the interface that is gone", |change| match change {
        Change::Removed(link) if link.index == index => Some(link),
        _ => None,
    });
    assert!(!gone.up || !DOWN, "{gone:?}");
    assert!(!watcher.snapshot().iter().any(|link| link.index == index));
}

/// The routes of the main table to `destination`.
fn routes_to(destination: &str) -> Vec<Route> {
    routes::list().unwrap().into_iter().filter(|route| route.table == routes::MAIN && route.destination == net(destination)).collect()
}

#[test]
#[ignore = "creates an interface"]
fn routes_are_added_replaced_and_removed() {
    let device = tun("hostnet-route", "10.97.6.1/24", "fd97:6::1/64");
    let index = device.index();
    for (destination, gateway, other, inside, own) in [
        ("198.51.100.0/24", "10.97.6.2", "10.97.6.3", "198.51.100.7", "10.97.6.1"),
        ("2001:db8:97::/48", "fd97:6::2", "fd97:6::3", "2001:db8:97::7", "fd97:6::1"),
    ] {
        let route = Route::new(net(destination)).link(index);
        // A route that is not there is added in place of none. Asked for it, a system may
        // answer with the route its destinations take now, which stays as it is.
        routes::replace(&route).unwrap();
        let found = routes_to(destination);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].link, found[0].gateway), (Some(index), None), "{found:?}");
        routes::remove(&route).unwrap();
        assert_eq!(routes_to(destination), []);

        routes::add(&route).unwrap();
        let found = routes_to(destination);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].link, found[0].gateway, found[0].kind), (Some(index), None, routes::Kind::Unicast), "{found:?}");
        let again = routes::add(&route).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists, "{again}");

        let by = routes::lookup(ip(inside)).unwrap();
        assert_eq!((by.destination, by.link, by.gateway, by.source), (net(destination), Some(index), None, Some(ip(own))), "{by:?}");

        // A route through a router to one destination among those of the route: the route to
        // all of them is the one the system answers with when asked for this one, and is
        // neither changed nor removed.
        let single = Route::new(IpNet::from(ip(inside))).link(index).gateway(ip(gateway));
        routes::replace(&single).unwrap();
        let found = routes_to(&single.destination.to_string());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].link, found[0].gateway), (Some(index), Some(ip(gateway))), "{found:?}");
        let found = routes_to(destination);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].link, found[0].gateway), (Some(index), None), "{found:?}");
        routes::remove(&single).unwrap();
        assert_eq!(routes_to(&single.destination.to_string()), []);

        let through = Route::new(net(destination)).link(index).gateway(ip(gateway));
        routes::replace(&through).unwrap();
        let found = routes_to(destination);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].gateway, Some(ip(gateway)), "{found:?}");
        assert_eq!(routes::lookup(ip(inside)).unwrap().gateway, Some(ip(gateway)));

        // A route that is not the one the system has is not removed.
        let wrong = routes::remove(&Route::new(net(destination)).link(index).gateway(ip(other))).unwrap_err();
        assert_eq!(wrong.kind(), io::ErrorKind::NotFound, "{wrong}");
        assert_eq!(routes_to(destination).len(), 1);
        routes::remove(&through).unwrap();
        assert_eq!(routes_to(destination), []);
        let gone = routes::remove(&through).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
    }
}

#[test]
#[ignore = "creates an interface"]
fn changes_of_routes_are_told() {
    let device = tun("hostnet-routes", "10.97.7.1/24", "fd97:7::1/64");
    let index = device.index();
    let mut watcher = routes::watch().unwrap();
    // A new interface is still being given routes by the system; the watcher has each of
    // them once it was told.
    let start = Instant::now();
    while watcher.snapshot() != routes::list().unwrap() {
        assert!(start.elapsed() < Duration::from_secs(10), "{:#?}\n{:#?}", watcher.snapshot(), routes::list().unwrap());
        std::thread::sleep(Duration::from_millis(5));
    }

    let route = Route::new(net("192.0.2.0/25")).link(index);
    routes::add(&route).unwrap();
    let added = await_change(&mut watcher, "the new route", |change| match change {
        Change::Added(route) if route.destination == net("192.0.2.0/25") => Some(route),
        _ => None,
    });
    assert_eq!((added.link, added.gateway, added.table), (Some(index), None, routes::MAIN));

    let through = Route::new(net("192.0.2.0/25")).link(index).gateway(ip("10.97.7.2"));
    routes::replace(&through).unwrap();
    // The route with the gateway is another route than the one without, which is gone.
    let mut removed = false;
    let mut added = false;
    await_change(&mut watcher, "the replaced route", |change| {
        match change {
            Change::Removed(route) if route.destination == net("192.0.2.0/25") => removed = route.gateway.is_none(),
            Change::Added(route) if route.destination == net("192.0.2.0/25") => added = route.gateway == Some(ip("10.97.7.2")),
            _ => {}
        }
        (removed && added).then_some(())
    });

    routes::remove(&through).unwrap();
    await_change(&mut watcher, "the removed route", |change| match change {
        Change::Removed(route) if route.destination == net("192.0.2.0/25") => Some(()),
        _ => None,
    });
    assert_eq!(watcher.snapshot(), routes::list().unwrap());

    // The routes of an interface go with it.
    routes::add(&route).unwrap();
    await_change(&mut watcher, "the route that is back", |change| match change {
        Change::Added(route) if route.destination == net("192.0.2.0/25") => Some(()),
        _ => None,
    });
    drop(device);
    await_change(&mut watcher, "the route of the interface that is gone", |change| match change {
        Change::Removed(route) if route.destination == net("192.0.2.0/25") => Some(()),
        _ => None,
    });
}

#[test]
fn a_destination_without_a_route_is_unreachable() {
    // An address of the block that is kept for documentation, whose route the test takes away
    // from under whatever default route the host has.
    if routes::list().unwrap().iter().any(|route| route.is_default() && route.destination.addr().is_ipv6()) {
        return;
    }
    let error = routes::lookup(ip("2001:db8::1")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable, "{error}");
}

/// Checks that the system names this process as the owner of a socket of the test.
#[cfg(not(target_os = "ios"))]
fn assert_own(protocol: Protocol, local: SocketAddr, remote: SocketAddr) {
    let owner = hostnet::owner(protocol, local, remote).unwrap().unwrap_or_else(|| panic!("no owner of {protocol:?} {local} to {remote}"));
    assert_eq!(owner.pid, Some(std::process::id()), "{local} to {remote}: {owner:?}");
    // Where the program is, without the links on the way that the system resolved; Windows
    // names a resolved path in a form of its own.
    let program = std::env::current_exe().unwrap();
    let program = if cfg!(windows) { program } else { program.canonicalize().unwrap() };
    // OpenBSD tells which program a process runs to nobody.
    assert_eq!(owner.path, cfg!(not(target_os = "openbsd")).then_some(program), "{owner:?}");
    #[cfg(unix)]
    {
        // SAFETY: the call takes nothing and cannot fail.
        assert_eq!(owner.uid, Some(unsafe { libc::getuid() }), "{owner:?}");
    }
}

/// An application of iOS learns the owner of a socket from the system's frameworks alone.
#[test]
#[cfg(target_os = "ios")]
fn the_owner_of_a_socket_is_not_told() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
    assert_eq!(hostnet::owner(Protocol::Tcp, local, remote).unwrap_err().kind(), io::ErrorKind::Unsupported);

    // What the application gives in the system's place is asked instead, for as long as it
    // is there.
    let own = std::process::id();
    hostnet::set_owner_finder(Some(move |protocol, from: SocketAddr, to: SocketAddr| {
        let mut owner = hostnet::Owner::unknown();
        owner.pid = Some(own);
        Ok((protocol == Protocol::Tcp && from == local && to == remote).then_some(owner))
    }));
    assert_eq!(hostnet::owner(Protocol::Tcp, local, remote).unwrap().and_then(|owner| owner.pid), Some(own));
    assert_eq!(hostnet::owner(Protocol::Udp, local, remote).unwrap(), None);
    hostnet::set_owner_finder(None::<fn(Protocol, SocketAddr, SocketAddr) -> io::Result<Option<hostnet::Owner>>>);
    assert_eq!(hostnet::owner(Protocol::Tcp, local, remote).unwrap_err().kind(), io::ErrorKind::Unsupported);
}

/// An application of Android has its sockets kept out of its own interface by the system's
/// service, which the library reaches through what the application gives it.
#[test]
#[cfg(target_os = "android")]
fn a_socket_is_protected_by_what_the_application_gives() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(socket::protect(&socket).unwrap_err().kind(), io::ErrorKind::Unsupported);
    // In the place of the system's service: a mark, which a test that is root may set.
    socket::set_protector(Some(|socket: std::os::fd::BorrowedFd<'_>| socket::set_mark(&socket, 0x20_0000)));
    socket::protect(&socket).unwrap();
    assert_eq!(socket::mark(&socket).unwrap(), 0x20_0000);
    socket::set_protector(None::<fn(std::os::fd::BorrowedFd<'_>) -> io::Result<()>>);
    assert_eq!(socket::protect(&socket).unwrap_err().kind(), io::ErrorKind::Unsupported);
}

#[test]
#[cfg(not(target_os = "ios"))]
fn the_owner_of_a_tcp_connection_is_found() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = TcpListener::bind(address).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_own(Protocol::Tcp, client.local_addr().unwrap(), client.peer_addr().unwrap());
        assert_own(Protocol::Tcp, server.local_addr().unwrap(), server.peer_addr().unwrap());
    }
}

/// OpenBSD has no IPv6 socket that carries IPv4.
#[test]
#[cfg(not(any(target_os = "openbsd", target_os = "ios")))]
fn the_owner_of_an_ipv4_connection_of_an_ipv6_socket_is_found() {
    let listener = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    listener.set_only_v6(false).unwrap();
    listener.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into()).unwrap();
    listener.listen(8).unwrap();
    let listener = TcpListener::from(listener);
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect_timeout(&SocketAddr::new(ip("127.0.0.1"), port), Duration::from_secs(5)).unwrap();
    let (server, _) = listener.accept().unwrap();
    // The socket names its ends as IPv4 addresses mapped into IPv6; both forms find it.
    let (local, remote) = (server.local_addr().unwrap(), server.peer_addr().unwrap());
    assert!(local.is_ipv6() && remote.is_ipv6(), "{local} {remote}");
    assert_own(Protocol::Tcp, local, remote);
    assert_own(Protocol::Tcp, client.peer_addr().unwrap(), client.local_addr().unwrap());
}

#[test]
#[cfg(not(target_os = "ios"))]
fn the_owner_of_a_udp_socket_is_found() {
    for (address, target) in [("127.0.0.1:0", "127.0.0.1:9"), ("[::1]:0", "[::1]:9")] {
        let target: SocketAddr = target.parse().unwrap();
        // A socket that is not connected is found by its own address.
        let loose = UdpSocket::bind(address).unwrap();
        assert_own(Protocol::Udp, loose.local_addr().unwrap(), target);
        let connected = UdpSocket::bind(address).unwrap();
        connected.connect(target).unwrap();
        assert_own(Protocol::Udp, connected.local_addr().unwrap(), target);
    }
}

#[test]
#[cfg(not(target_os = "ios"))]
fn a_socket_nobody_has_has_no_owner() {
    // A port that nothing sends from: the tests that run at the same time take theirs from
    // the ports the system hands out, which begin far above it.
    let local = SocketAddr::new(ip("127.0.0.1"), 1);
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        assert_eq!(hostnet::owner(protocol, local, "127.0.0.1:9".parse().unwrap()).unwrap(), None);
    }
    // A socket that listens on a port is not a connection from that port.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(hostnet::owner(Protocol::Tcp, listener.local_addr().unwrap(), "127.0.0.1:9".parse().unwrap()).unwrap(), None);
}

/// A connection that was closed and waits out its time is the kernel's, of no process.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_closed_connection_has_no_owner() {
    use std::io::Read;
    use std::net::Shutdown;

    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = TcpListener::bind(address).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        // The client closes first, and waits out its time once the server has closed too.
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(server.read(&mut [0u8; 1]).unwrap(), 0);
        drop(server);
        assert_eq!(client.read(&mut [0u8; 1]).unwrap(), 0);
        drop(client);
        assert_eq!(hostnet::owner(Protocol::Tcp, local, remote).unwrap(), None);
    }
}

/// A socket that a process of one user made and a process of another user has is found
/// with the process that has it.
#[test]
#[ignore = "runs a program as another user"]
#[cfg(target_os = "linux")]
fn a_socket_handed_to_another_user_is_found() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = socket.local_addr().unwrap();
    let fd = socket.as_raw_fd();
    let mut command = std::process::Command::new("sleep");
    command.arg("60").uid(65534).gid(65534);
    // The child keeps the socket as a descriptor that outlives the program it runs: a copy has
    // none of the flags of the original, which closes with the program.
    // SAFETY: the closure makes plain calls on descriptors, which may come between the
    // child's start and the program it runs.
    unsafe {
        command.pre_exec(move || {
            let kept = if fd == 3 { libc::fcntl(fd, libc::F_SETFD, 0) } else { libc::dup2(fd, 3) };
            if kept < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        });
    }
    let mut child = command.spawn().unwrap();
    drop(socket);
    let owner = hostnet::owner(Protocol::Udp, local, "127.0.0.1:9".parse().unwrap()).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let owner = owner.expect("an owner of the socket");
    // SAFETY: the call takes nothing and cannot fail.
    assert_eq!((owner.pid, owner.uid), (Some(child.id()), Some(unsafe { libc::getuid() })), "{owner:?}");
}

#[test]
fn a_socket_tells_its_family() {
    assert_eq!(socket::family(&UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap(), Family::V4);
    assert_eq!(socket::family(&TcpListener::bind("[::1]:0").unwrap()).unwrap(), Family::V6);
    let unbound = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    assert_eq!(socket::family(&unbound).unwrap(), Family::V6);
}

#[test]
fn the_probes_of_an_idle_connection_are_set() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let options = socket2::SockRef::from(&stream);
    assert!(!options.keepalive().unwrap());
    let keepalive = socket::Keepalive { idle: Duration::from_millis(41_500), interval: Duration::from_secs(7), count: 4 };
    socket::set_keepalive(&stream, Some(keepalive)).unwrap();
    assert!(options.keepalive().unwrap());
    // OpenBSD probes as the whole system is set to.
    #[cfg(not(target_os = "openbsd"))]
    assert_eq!(options.tcp_keepalive_retries().unwrap(), 4);
    #[cfg(all(unix, not(target_os = "openbsd")))]
    assert_eq!((options.tcp_keepalive_time().unwrap(), options.tcp_keepalive_interval().unwrap()), (Duration::from_secs(42), Duration::from_secs(7)));
    socket::set_keepalive(&stream, None).unwrap();
    assert!(!options.keepalive().unwrap());
}

#[test]
fn a_listener_takes_data_with_the_first_packet() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        match socket::set_fast_open(&TcpListener::bind(address).unwrap(), 64) {
            Ok(()) => {}
            // FreeBSD refuses until its administrator turns the feature on; NetBSD, OpenBSD
            // and illumos do not have it.
            Err(error) if cfg!(target_os = "freebsd") => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}"),
            Err(error) if cfg!(any(target_os = "netbsd", target_os = "openbsd", target_os = "illumos")) => assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}"),
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
#[cfg(unix)]
fn the_class_of_service_is_set() {
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket::set_dscp(&v4, 46).unwrap();
    assert_eq!(socket2::SockRef::from(&v4).tos_v4().unwrap(), 46 << 2);
    let v6 = UdpSocket::bind("[::]:0").unwrap();
    socket::set_dscp(&v6, 10).unwrap();
    #[cfg(not(target_os = "ios"))]
    assert_eq!(socket2::SockRef::from(&v6).tclass_v6().unwrap(), 10 << 2);
    assert_eq!(socket::set_dscp(&v6, 64).unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

/// Windows marks the packets themselves, which are read where they leave.
#[test]
#[ignore = "creates an interface and marks packets"]
#[cfg(windows)]
fn the_class_of_service_is_in_the_packets() {
    let (_device, mut reader) = tun_read("hostnet-class", "10.97.46.1/24", "fd97:46::1/64");
    for (neighbor, class) in [("10.97.46.2:4401", 46u8), ("[fd97:46::2]:4401", 10)] {
        let neighbor: SocketAddr = neighbor.parse().unwrap();
        let socket = udp(neighbor);
        socket.connect(neighbor).unwrap();
        match socket::set_dscp(&socket, class) {
            // A Windows before Windows 11 25H2 marks no packets of IPv6.
            Err(error) if neighbor.is_ipv6() && error.kind() == io::ErrorKind::Unsupported => continue,
            set => set.unwrap(),
        }
        // The same socket is marked anew.
        socket::set_dscp(&socket, class).unwrap();
        socket.send(b"hostnet").unwrap();
        let mut packet = [0u8; 2048];
        let field = loop {
            let length = reader.blocking_recv_packet(&mut packet).expect("the datagram in the interface");
            let packet = &packet[..length];
            let (protocol, to, transport, field) = match packet[0] >> 4 {
                4 => (packet[9], IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()), usize::from(packet[0] & 0xf) * 4, packet[1]),
                6 => (packet[6], IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()), 40, (packet[0] << 4) | (packet[1] >> 4)),
                _ => continue,
            };
            if protocol == 17 && to == neighbor.ip() && u16::from_be_bytes([packet[transport + 2], packet[transport + 3]]) == neighbor.port() {
                break field;
            }
        };
        assert_eq!(field >> 2, class);
    }
    assert_eq!(socket::set_dscp(&udp("10.97.46.2:1".parse().unwrap()), 64).unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

/// The Apple systems bind a socket of either family to an interface for anyone, before and
/// after the socket has an address.
#[test]
#[cfg(target_vendor = "apple")]
fn a_socket_is_bound_to_an_interface_and_freed() {
    let loopback = links::list().unwrap().into_iter().find(|link| link.kind == Kind::Loopback).unwrap().index;
    for target in ["127.0.0.1:9", "[::1]:9"] {
        let target: SocketAddr = target.parse().unwrap();
        for socket in [udp(target), unbound(target)] {
            assert_eq!(socket::bound_link(&socket).unwrap(), 0);
            socket::bind_link(&socket, loopback).unwrap();
            assert_eq!(socket::bound_link(&socket).unwrap(), loopback);
            socket.send_to(b"hostnet", target).unwrap();
            socket::bind_link(&socket, 0).unwrap();
            assert_eq!(socket::bound_link(&socket).unwrap(), 0);
        }
    }
}

/// Windows connects with the first data in hand: the data arrives, whether the first packet
/// took it or one after it did, and the socket goes on as any connected one.
#[test]
#[cfg(windows)]
fn a_connection_is_made_with_its_first_data() {
    use std::io::{Read, Write};

    for host in ["127.0.0.1", "::1"] {
        let listener = TcpListener::bind(SocketAddr::new(ip(host), 0)).unwrap();
        socket::set_fast_open(&listener, 16).unwrap();
        let to = listener.local_addr().unwrap();
        // The second connection comes from a host that connected before.
        for _ in 0..2 {
            let domain = if to.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
            let client = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).unwrap();
            assert_eq!(socket::connect_with(&client, to, b"first data").unwrap(), 10);
            let mut client = TcpStream::from(client);
            let (mut server, from) = listener.accept().unwrap();
            assert_eq!((from, client.peer_addr().unwrap()), (client.local_addr().unwrap(), to));
            let mut read = [0u8; 10];
            server.read_exact(&mut read).unwrap();
            assert_eq!(&read, b"first data");
            server.write_all(b"answer").unwrap();
            let mut answer = [0u8; 6];
            client.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"answer");
            client.write_all(b"more").unwrap();
            let mut more = [0u8; 4];
            server.read_exact(&mut more).unwrap();
            assert_eq!(&more, b"more");
        }
        // Nobody listens there: the call says so.
        let nobody = SocketAddr::new(ip(host), 1);
        let client = socket2::Socket::new(if to.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 }, socket2::Type::STREAM, None).unwrap();
        assert!(socket::connect_with(&client, nobody, b"x").is_err());
    }
}

/// A datagram is received with the address it was sent to.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn where_a_datagram_was_going_is_told() {
    for host in ["127.0.0.1", "::1"] {
        let receiver = UdpSocket::bind(SocketAddr::new(ip(host), 0)).unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buffer = [0u8; 64];
        let to = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind(SocketAddr::new(ip(host), 0)).unwrap();
        // A socket that was not told to keep the address has none to give.
        sender.send_to(b"first", to).unwrap();
        assert_eq!(socket::recv_from_to(&receiver, &mut buffer).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        socket::set_recv_destination(&receiver, true).unwrap();
        sender.send_to(b"second", to).unwrap();
        let (length, from, went) = socket::recv_from_to(&receiver, &mut buffer).unwrap();
        assert_eq!((&buffer[..length], from, went), (&b"second"[..], sender.local_addr().unwrap(), to));
        // A socket that keeps more about each datagram, which the kernel tells before the
        // address, tells the address as well.
        let keep = |level: libc::c_int, option: libc::c_int| {
            use std::os::fd::AsRawFd;
            let on: libc::c_int = 1;
            // SAFETY: the value is readable for its length.
            let set = unsafe { libc::setsockopt(receiver.as_raw_fd(), level, option, (&raw const on).cast(), size_of::<libc::c_int>() as libc::socklen_t) };
            assert_eq!(set, 0, "{}", io::Error::last_os_error());
        };
        keep(libc::SOL_SOCKET, libc::SO_TIMESTAMP);
        if to.is_ipv4() {
            keep(libc::IPPROTO_IP, libc::IP_PKTINFO);
            keep(libc::IPPROTO_IP, libc::IP_RECVTTL);
        } else {
            keep(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO);
            keep(libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT);
        }
        sender.send_to(b"third", to).unwrap();
        let (length, from, went) = socket::recv_from_to(&receiver, &mut buffer).unwrap();
        assert_eq!((&buffer[..length], from, went), (&b"third"[..], sender.local_addr().unwrap(), to));
    }
    // A socket of IPv6 that takes IPv4 too tells of a datagram of IPv4 as one of IPv4.
    let receiver = UdpSocket::bind("[::]:0").unwrap();
    receiver.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    socket::set_recv_destination(&receiver, true).unwrap();
    let to = SocketAddr::new(ip("127.0.0.1"), receiver.local_addr().unwrap().port());
    UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"mapped", to).unwrap();
    let mut buffer = [0u8; 64];
    let (length, _, went) = socket::recv_from_to(&receiver, &mut buffer).unwrap();
    assert_eq!((&buffer[..length], went), (&b"mapped"[..], to));
}

/// A connection that is made to open with its first data carries the data, whether the first
/// packet took it or one after it did.
#[test]
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn a_connection_opens_with_its_first_data() {
    use std::io::{Read, Write};

    for host in ["127.0.0.1", "::1"] {
        let listener = TcpListener::bind(SocketAddr::new(ip(host), 0)).unwrap();
        // A system that keeps this to its administrator still takes connections the usual
        // way.
        let _ = socket::set_fast_open(&listener, 16);
        let to = listener.local_addr().unwrap();
        // The second connection comes from a host that connected before.
        for _ in 0..2 {
            let domain = if to.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
            let client = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).unwrap();
            socket::connect_fast_open(&client, to).unwrap();
            let mut client = TcpStream::from(client);
            client.write_all(b"first data").unwrap();
            let (mut server, from) = listener.accept().unwrap();
            assert_eq!(from, client.local_addr().unwrap());
            let mut read = [0u8; 10];
            server.read_exact(&mut read).unwrap();
            assert_eq!(&read, b"first data");
            server.write_all(b"answer").unwrap();
            let mut answer = [0u8; 6];
            client.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"answer");
        }
    }
}

/// Whether a datagram that `socket` sends to `target` comes out of the interface the reader
/// reads, within a moment.
fn arrives(reader: &mut xtun::Reader, socket: &UdpSocket, target: SocketAddr) -> bool {
    // A network that cannot be reached is as good an answer as a datagram that left
    // another way.
    if socket.send_to(b"hostnet", target).is_err() {
        return false;
    }
    let mut packet = [0u8; 2048];
    loop {
        let length = match reader.blocking_recv_packet(&mut packet) {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return false,
            Err(error) => panic!("{error}"),
        };
        let packet = &packet[..length];
        let (protocol, to, transport) = match packet[0] >> 4 {
            4 => (packet[9], IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()), usize::from(packet[0] & 0xf) * 4),
            6 => (packet[6], IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()), 40),
            _ => continue,
        };
        if protocol == 17 && to == target.ip() && u16::from_be_bytes([packet[transport + 2], packet[transport + 3]]) == target.port() {
            return true;
        }
    }
}

/// A TUN device as [`tun`] makes it, with the end that reads what the system sends into it.
fn tun_read(name: &str, v4: &str, v6: &str) -> (xtun::Device<xtun::Ip>, xtun::Reader) {
    let builder = Tun::builder().address(net(v4)).address(net(v6));
    let builder = if LINUX || cfg!(windows) { builder.name(name) } else { builder };
    #[cfg(windows)]
    let builder = builder.wintun(std::env::var_os("XTUN_WINTUN").expect("XTUN_WINTUN names wintun.dll"));
    let (device, mut queues) = builder.build().expect("an interface: these tests run as root");
    let (mut reader, _writer) = queues.remove(0).split().unwrap();
    reader.set_timeout(Some(Duration::from_millis(300)));
    (device, reader)
}

/// A UDP socket of the family of `target`.
fn udp(target: SocketAddr) -> UdpSocket {
    UdpSocket::bind(if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).unwrap()
}

/// A UDP socket of the family of `target` that has no address yet, as a socket is when its
/// way is chosen.
fn unbound(target: SocketAddr) -> UdpSocket {
    let domain = if target.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP)).unwrap().into()
}

#[test]
#[ignore = "creates interfaces and changes the routes"]
#[cfg(any(target_os = "linux", target_os = "android", windows))]
fn a_bound_socket_sends_through_its_interface() {
    let (near, mut near_reader) = tun_read("hostnet-near", "10.97.30.1/24", "fd97:30::1/64");
    let (far, mut far_reader) = tun_read("hostnet-far", "10.97.31.1/24", "fd97:31::1/64");
    for (destination, inside) in [("192.0.2.128/26", "192.0.2.137"), ("2001:db8:106::/48", "2001:db8:106::9")] {
        // Two ways to the same destinations, of which the routes prefer the first.
        routes::add(&Route::new(net(destination)).link(near.index()).metric(10)).unwrap();
        routes::add(&Route::new(net(destination)).link(far.index()).metric(900)).unwrap();
        let socket = udp(SocketAddr::new(ip(inside), 0));
        let to = |port: u16| SocketAddr::new(ip(inside), port);
        assert!(arrives(&mut near_reader, &socket, to(4101)));
        socket::bind_link(&socket, far.index()).unwrap();
        assert!(arrives(&mut far_reader, &socket, to(4102)));
        assert!(!arrives(&mut near_reader, &socket, to(4103)));
        socket::bind_link(&socket, 0).unwrap();
        assert!(arrives(&mut near_reader, &socket, to(4104)));
        // A connection goes the way its socket was bound before it connected.
        let stream = socket2::Socket::new(socket2::Domain::for_address(to(4105)), socket2::Type::STREAM, None).unwrap();
        socket::bind_link(&stream, far.index()).unwrap();
        stream.set_nonblocking(true).unwrap();
        let _ = stream.connect(&to(4105).into());
        // Among whatever else the interface carries, the first packet of the connection.
        let mut packet = [0u8; 2048];
        loop {
            let length = far_reader.blocking_recv_packet(&mut packet).expect("the first packet of the connection");
            let (protocol, transport) = if packet[0] >> 4 == 4 { (packet[9], usize::from(packet[0] & 0xf) * 4) } else { (packet[6], 40) };
            if protocol == 6 && length >= transport + 4 && u16::from_be_bytes([packet[transport + 2], packet[transport + 3]]) == 4105 {
                break;
            }
        }
    }
}

#[test]
#[cfg(not(target_os = "ios"))]
fn the_resolvers_of_the_host_are_listed() {
    let listed = resolvers::list().unwrap();
    let keys: Vec<(Option<u32>, &[String])> = listed.iter().map(|resolvers| (resolvers.link, resolvers.domains.as_slice())).collect();
    assert!(keys.is_sorted() && keys.windows(2).all(|pair| pair[0] != pair[1]), "{listed:?}");
    let all = links::list().unwrap();
    for resolvers in &listed {
        assert!(resolvers.link.is_none_or(|index| all.iter().any(|link| link.index == index)), "{resolvers:?}");
        assert!(resolvers.search.iter().all(|domain| !domain.is_empty()), "{resolvers:?}");
        assert!(resolvers.domains.iter().all(|domain| !domain.is_empty()), "{resolvers:?}");
    }
    let watcher = resolvers::watch().unwrap();
    assert_eq!(watcher.snapshot(), resolvers::list().unwrap());
}

/// The systems that keep their resolvers in a file: the file is written anew, as the
/// programs that keep it do.
#[test]
#[ignore = "changes the resolvers of the host"]
#[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
fn changes_of_the_resolvers_are_told() {
    const FILE: &str = "/etc/resolv.conf";
    let before = std::fs::read(FILE).ok();
    let mut watcher = resolvers::watch().unwrap();
    let written = |servers: &[IpAddr], search: &[String]| -> bool {
        resolvers::list().unwrap().iter().any(|resolvers| resolvers.link.is_none() && resolvers.servers == servers && resolvers.search == search)
    };
    // Written in place, and written beside and moved into place.
    std::fs::write(FILE, "nameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch one.example two.example\n").unwrap();
    let told = await_change(&mut watcher, "the resolvers that were written", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if new.servers == [ip("192.0.2.53"), ip("2001:db8::53")] => Some(new),
        _ => None,
    });
    assert_eq!((told.link, told.search.as_slice()), (None, &["one.example".to_owned(), "two.example".to_owned()][..]));
    assert!(written(&[ip("192.0.2.53"), ip("2001:db8::53")], &told.search));
    let beside = format!("{FILE}.hostnet-test");
    std::fs::write(&beside, "nameserver 192.0.2.54\n").unwrap();
    // A file that the system mounted over cannot be replaced, and is written in place again.
    if std::fs::rename(&beside, FILE).is_err() {
        std::fs::remove_file(&beside).unwrap();
        std::fs::write(FILE, "nameserver 192.0.2.54\n").unwrap();
    }
    await_change(&mut watcher, "the resolvers that were moved into place", |change| match change {
        Change::Changed { new, .. } if new.servers == [ip("192.0.2.54")] && new.search.is_empty() => Some(()),
        _ => None,
    });
    match before {
        Some(before) => std::fs::write(FILE, before).unwrap(),
        None => std::fs::remove_file(FILE).unwrap(),
    }
}

/// A file for what an installation keeps, of this run of the tests alone.
fn state_file(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("hostnet-test-{}-{name}", std::process::id()))
}

#[test]
#[ignore = "creates an interface and changes the routes"]
fn traffic_to_chosen_destinations_goes_into_the_interface() {
    let (device, mut reader) = tun_read("hostnet-chosen", "10.97.40.1/24", "fd97:40::1/64");
    let index = device.index();
    let state = state_file("chosen");
    // Addresses that are kept for tests, so that the host that runs the test goes on as it
    // was.
    let builder = || {
        Divert::builder(index)
            .include(&[net("203.0.113.0/26"), net("2001:db8:40::/46")])
            .exclude(&[net("203.0.113.16/28"), net("2001:db8:41::/48")])
            .state(&state)
    };
    let Some(divert) = installed(builder()) else { return };
    assert!(state.exists());
    for (inside, excluded) in [("203.0.113.9", "203.0.113.17"), ("2001:db8:40::9", "2001:db8:41::9")] {
        assert_eq!(routes::lookup(ip(inside)).unwrap().link, Some(index));
        assert!(!routes::lookup(ip(excluded)).is_ok_and(|route| route.link == Some(index)));
        assert!(arrives(&mut reader, &udp(SocketAddr::new(ip(inside), 0)), SocketAddr::new(ip(inside), 4201)));
        assert!(!arrives(&mut reader, &udp(SocketAddr::new(ip(inside), 0)), SocketAddr::new(ip(excluded), 4202)));
        // A socket of the program itself goes as it would without the interface.
        let own = unbound(SocketAddr::new(ip(inside), 0));
        match divert.exempt(&own, ip(inside)) {
            Ok(_kept) => assert!(!arrives(&mut reader, &own, SocketAddr::new(ip(inside), 4203))),
            // A host without a default route of the family has no other way, and FreeBSD,
            // NetBSD and OpenBSD bind no socket to an interface.
            Err(error) => assert!(matches!(error.kind(), io::ErrorKind::NetworkUnreachable | io::ErrorKind::Unsupported), "{error}"),
        }
    }
    // The routes are those of what is left of the included prefixes.
    let left = ["203.0.113.0/28", "203.0.113.32/27", "2001:db8:40::/48", "2001:db8:42::/47"].map(net);
    let installed: Vec<Route> = routes::list().unwrap().into_iter().filter(|route| route.link == Some(index) && left.contains(&route.destination)).collect();
    assert_eq!(installed.len(), 4, "{installed:#?}");

    let file = std::fs::read(&state).unwrap();
    divert.remove().unwrap();
    assert!(!state.exists());
    assert_ne!(routes::lookup(ip("203.0.113.9")).ok().and_then(|route| route.link), Some(index));
    // What a program that ended without removing anything leaves behind is removed by the
    // next installation with the same file. On Linux the routes come with rules, and the
    // tests of the rules have this.
    if !LINUX {
        for route in &installed {
            routes::add(route).unwrap();
        }
        std::fs::write(&state, file).unwrap();
        assert_eq!(routes::lookup(ip("203.0.113.9")).unwrap().link, Some(index));
    }
    let other = Divert::builder(index).include(&[net("203.0.113.64/27")]).state(&state).install().unwrap();
    assert_ne!(routes::lookup(ip("203.0.113.9")).ok().and_then(|route| route.link), Some(index));
    assert_eq!(routes::lookup(ip("203.0.113.73")).unwrap().link, Some(index));
    drop(other);
    assert_ne!(routes::lookup(ip("203.0.113.73")).ok().and_then(|route| route.link), Some(index));
    assert!(!state.exists());
}

/// An installation that fails because the system has one of its routes already takes away
/// the routes it added, and leaves that one to the system.
#[test]
#[ignore = "creates an interface and changes the routes"]
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn a_route_the_system_had_stays_when_an_installation_fails() {
    let device = tun("hostnet-had", "10.97.43.1/24", "fd97:43::1/64");
    let index = device.index();
    let prefixes = [net("203.0.113.0/27"), net("203.0.113.64/27")];
    // The routes an installation adds, in the order of their prefixes: the system has the
    // second already when the next one adds them.
    let divert = Divert::builder(index).include(&prefixes).install().unwrap();
    let added: Vec<Route> = routes::list().unwrap().into_iter().filter(|route| route.link == Some(index) && prefixes.contains(&route.destination)).collect();
    assert_eq!(added.len(), 2, "{added:#?}");
    divert.remove().unwrap();
    let had = added.iter().find(|route| route.destination == prefixes[1]).unwrap();
    routes::add(had).unwrap();
    let failed = Divert::builder(index).include(&prefixes).install().err().expect("an installation that fails");
    assert_eq!(failed.kind(), io::ErrorKind::AlreadyExists, "{failed}");
    assert_eq!(routes_to("203.0.113.0/27"), []);
    assert_eq!(routes_to("203.0.113.64/27").len(), 1);
    routes::remove(had).unwrap();
}

/// Waits until `met` holds, and tells of the routes if it never does.
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "illumos"))]
fn until(what: &str, met: impl Fn() -> bool) {
    let start = Instant::now();
    while !met() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}: {:#?}", routes::list().unwrap());
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The systems that bind no socket to an interface: a socket that is set apart leaves the
/// way its destination was reached before, here through a router on another interface.
#[test]
#[ignore = "creates interfaces and changes the routes"]
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
fn what_is_set_apart_goes_the_way_it_went_before() {
    use hostnet::routes::Origin;

    let (uplink, mut before) = tun_read("hostnet-before", "10.97.44.1/24", "fd97:44::1/64");
    let (device, mut reader) = tun_read("hostnet-around", "10.97.45.1/24", "fd97:45::1/64");
    let ways = [("203.0.113.0/24", "10.97.44.2", "10.97.44.3", "203.0.113.0/25", "203.0.113.9"), ("2001:db8:113::/48", "fd97:44::2", "fd97:44::3", "2001:db8:113::/49", "2001:db8:113::9")];
    for (destination, router, ..) in ways {
        routes::add(&Route::new(net(destination)).gateway(ip(router)).link(uplink.index())).unwrap();
    }
    let ours = || routes::list().unwrap().into_iter().filter(|route| route.origin == Origin::Other(2)).collect::<Vec<Route>>();
    let divert = Divert::builder(device.index()).include(&ways.map(|(_, _, _, taken, _)| net(taken))).install().unwrap();

    for (destination, router, other, _, inside) in ways {
        let target = SocketAddr::new(ip(inside), 4301);
        assert!(arrives(&mut reader, &udp(target), target));
        let own = unbound(target);
        let kept = divert.exempt(&own, ip(inside)).unwrap();
        assert!(arrives(&mut before, &own, target), "{:#?}", ours());

        // FreeBSD and OpenBSD keep a routing table for such sockets, which follows the main
        // table: the socket uses it, and a route that changes there changes in it.
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        {
            let table = 1;
            // FreeBSD before 14.3 does not tell the table of a socket.
            match socket::table(&own) {
                Err(error) if cfg!(target_os = "freebsd") && error.kind() == io::ErrorKind::Unsupported => {}
                told => assert_eq!(told.unwrap(), table),
            }
            let copied = |router: &str| ours().iter().any(|route| route.table == table && route.destination == net(destination) && route.gateway == Some(ip(router)));
            assert!(copied(router), "{:#?}", ours());
            routes::replace(&Route::new(net(destination)).gateway(ip(other)).link(uplink.index())).unwrap();
            until("the table follows a route that changed", || copied(other) && !copied(router));
            assert!(arrives(&mut before, &own, target));
            // A socket that was not set apart goes into the interface as before.
            assert!(arrives(&mut reader, &udp(target), target));
            drop(kept);
        }
        // NetBSD keeps a route for the destination, through the router that led to it,
        // until the last socket that needs it lets go of it.
        #[cfg(target_os = "netbsd")]
        {
            let through = |router: &str| ours().iter().any(|route| route.destination == IpNet::from(ip(inside)) && route.gateway == Some(ip(router)));
            assert!(through(router), "{:#?}", ours());
            let again = divert.exempt(&udp(target), ip(inside)).unwrap();
            routes::replace(&Route::new(net(destination)).gateway(ip(other)).link(uplink.index())).unwrap();
            until("the route follows the router that changed", || through(other) && !through(router));
            drop(kept);
            assert!(through(other));
            assert!(arrives(&mut before, &own, target));
            drop(again);
            assert_eq!(ours(), []);
            assert!(arrives(&mut reader, &udp(target), target));
        }
    }

    divert.remove().unwrap();
    assert_eq!(ours(), []);
}

/// The systems that bind a socket to an interface: a socket that is set apart is bound to
/// the interface its destination is reached through without the one that takes the traffic.
#[test]
#[ignore = "creates interfaces and changes the routes"]
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "illumos", windows))]
fn what_is_set_apart_is_bound_to_the_interface_it_left_through() {
    let before = tun("hostnet-before", "10.97.44.1/24", "fd97:44::1/64");
    let device = tun("hostnet-around", "10.97.45.1/24", "fd97:45::1/64");
    for (taken, near, inside, outside) in [("203.0.113.0/24", "203.0.113.0/25", "203.0.113.9", "203.0.113.200"), ("2001:db8:113::/48", "2001:db8:113::/49", "2001:db8:113::9", "2001:db8:113:8000::9")] {
        // A route to some of the destinations that is ahead of those into the interface.
        routes::add(&Route::new(net(near)).link(before.index())).unwrap();
        let Some(divert) = installed(Divert::builder(device.index()).include(&[net(taken)])) else { return };
        assert_eq!(routes::lookup(ip(outside)).unwrap().link, Some(device.index()));

        let target = SocketAddr::new(ip(inside), 4301);
        let own = udp(target);
        assert_eq!(socket::bound_link(&own).unwrap(), 0);
        let _kept = divert.exempt(&own, ip(inside)).unwrap();
        assert_eq!(socket::bound_link(&own).unwrap(), before.index());

        // A destination that only the interface reaches leaves where the default route of
        // the host leads, if the host has one.
        let own = udp(target);
        let default = Monitor::builder().exclude(device.index()).build().unwrap().default_route(Family::of(&ip(outside)));
        match (default, divert.exempt(&own, ip(outside))) {
            (Some(default), Ok(_kept)) => assert_eq!(socket::bound_link(&own).unwrap(), default.link),
            (None, Err(error)) => assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable, "{error}"),
            (default, set_apart) => panic!("{default:?}, {set_apart:?}"),
        }
        divert.remove().unwrap();
    }
}

/// illumos looks for the route of a socket that was bound to an interface among the routes
/// that are bound to the interface, and a route through a router that was added without an
/// interface is bound to none. While traffic is sent into an interface, such a route has a
/// twin that a socket which was set apart goes by.
#[test]
#[ignore = "creates interfaces and changes the routes"]
#[cfg(target_os = "illumos")]
fn a_socket_that_is_set_apart_goes_by_a_route_that_names_no_interface() {
    use hostnet::routes::Origin;

    let (uplink, mut before) = tun_read("hostnet-before", "10.97.46.1/24", "fd97:46::1/64");
    let (device, mut reader) = tun_read("hostnet-around", "10.97.47.1/24", "fd97:47::1/64");
    let twins = || routes::list().unwrap().into_iter().filter(|route| route.origin == Origin::Other(2)).collect::<Vec<Route>>();
    for (destination, router, taken, inside, outside) in
        [("203.0.113.0/24", "10.97.46.2", "203.0.113.0/25", "203.0.113.9", "203.0.113.200"), ("2001:db8:113::/48", "fd97:46::2", "2001:db8:113::/49", "2001:db8:113::9", "2001:db8:113:8000::9")]
    {
        let unbound = Route::new(net(destination)).gateway(ip(router));
        routes::add(&unbound).unwrap();
        let found = routes_to(destination);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].gateway, found[0].link), (Some(ip(router)), Some(uplink.index())), "{found:?}");
        let target = SocketAddr::new(ip(outside), 4401);
        assert!(arrives(&mut before, &udp(target), target));
        // Bound to the interface the route leaves through, a socket does not find the route.
        let bound = udp(target);
        socket::bind_link(&bound, uplink.index()).unwrap();
        assert_eq!(socket::bound_link(&bound).unwrap(), uplink.index());
        assert!(!arrives(&mut before, &bound, target));
        let asked = || routes::Lookup::new(ip(outside)).link(uplink.index()).run();
        assert_eq!(asked().unwrap_err().kind(), io::ErrorKind::NetworkUnreachable);

        let divert = Divert::builder(device.index()).include(&[net(taken)]).install().unwrap();
        assert!(arrives(&mut reader, &udp(target), SocketAddr::new(ip(inside), 4402)));
        let made = twins();
        assert!(made.iter().any(|route| route.destination == net(destination) && route.gateway == Some(ip(router)) && route.link == Some(uplink.index())), "{made:#?}");
        assert!(arrives(&mut before, &bound, target));
        let by = asked().unwrap();
        assert_eq!((by.destination, by.gateway, by.link), (net(destination), Some(ip(router)), Some(uplink.index())), "{by:?}");
        let own = udp(target);
        let _kept = divert.exempt(&own, ip(outside)).unwrap();
        assert_eq!(socket::bound_link(&own).unwrap(), uplink.index());
        assert!(arrives(&mut before, &own, target));

        // A twin goes with its route, and they all go with the installation.
        routes::remove(&unbound).unwrap();
        until("the twin goes with its route", || !twins().iter().any(|route| route.destination == net(destination)));
        assert_eq!(routes_to(destination), []);
        routes::add(&unbound).unwrap();
        until("the route that is back has a twin", || twins().iter().any(|route| route.destination == net(destination)));
        divert.remove().unwrap();
        assert!(!twins().iter().any(|route| route.destination == net(destination)), "{:#?}", twins());
        assert_eq!(routes_to(destination).len(), 1);
        routes::remove(&unbound).unwrap();
    }

    // A route keeps the largest packet it was given, and one that was given none has none.
    let small = Route::new(net("198.51.100.0/24")).link(uplink.index()).mtu(1340);
    routes::add(&small).unwrap();
    routes::add(&Route::new(net("192.0.2.0/24")).link(uplink.index())).unwrap();
    assert_eq!((routes_to("198.51.100.0/24")[0].mtu, routes_to("192.0.2.0/24")[0].mtu), (Some(1340), None));
}

/// Windows refuses, under the strict setting, the questions another program asks a resolver
/// by another interface than the one that takes the traffic.
#[test]
#[ignore = "creates an interface and installs filters"]
#[cfg(windows)]
fn what_would_leave_another_way_is_refused_when_strict() {
    let device = tun("hostnet-strict", "10.97.41.1/24", "fd97:41::1/64");
    let index = device.index();
    // A resolver of the machine's own, which is no router on every network.
    let resolver = resolvers::list()
        .unwrap()
        .into_iter()
        .flat_map(|resolvers| resolvers.servers)
        .find(|server| server.is_ipv4() && !server.is_loopback())
        .expect("a resolver of IPv4, which the test machine has");
    // The system's own tool, which is another program than this one, asks the resolver.
    let answered = || {
        let asked = std::process::Command::new("nslookup").args(["-timeout=2", "-retry=1", "example.com.", &resolver.to_string()]).output().unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&asked.stdout), String::from_utf8_lossy(&asked.stderr));
        !said.contains("timed out") && !said.contains("No response")
    };
    assert!(answered());
    let divert = Divert::builder(index).include(&[net("203.0.113.0/26")]).strict(true).install().unwrap();
    assert!(!answered());
    // This program's own connections go on as before: the router takes the connection or
    // turns it down itself, where a filter would refuse it before it left.
    match TcpStream::connect_timeout(&SocketAddr::new(resolver, 53), Duration::from_secs(5)) {
        Err(error) if error.kind() != io::ErrorKind::ConnectionRefused => panic!("{error}"),
        _ => {}
    }
    divert.remove().unwrap();
    assert!(answered());
}

/// Waits until the monitor reports a change.
fn await_changed(monitor: &mut Monitor) {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let start = Instant::now();
    while monitor.poll_changed(&mut cx).map(Result::unwrap).is_pending() {
        assert!(start.elapsed() < Duration::from_secs(10), "no change of a default route was reported");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The default route of a family as the interface and the gateway it names.
fn default_of(monitor: &Monitor, family: Family) -> Option<(u32, Option<IpAddr>)> {
    monitor.default_route(family).map(|route| (route.link, route.gateway))
}

#[test]
fn the_default_route_is_where_packets_to_elsewhere_go() {
    let monitor = Monitor::builder().build().unwrap();
    // Addresses that are kept for documents, which only a default route leads to.
    for (family, elsewhere) in [(Family::V4, "203.0.113.77"), (Family::V6, "2001:db8:77::77")] {
        let listed: Vec<Route> = routes::list().unwrap().into_iter().filter(|route| route.is_default() && Family::of(&route.destination.addr()) == family).collect();
        match monitor.default_route(family) {
            Some(default) => {
                assert!(listed.iter().any(|route| route.link == Some(default.link) && route.gateway == default.gateway), "{default:?} is none of {listed:#?}");
                // Unless the host has a route of its own for them: something that takes the
                // host's traffic into an interface has, and NetBSD refuses the addresses
                // that are kept for documents.
                if let Ok(by) = routes::lookup(ip(elsewhere))
                    && by.is_default()
                {
                    assert_eq!((by.link, by.gateway), (Some(default.link), default.gateway), "{by:?}");
                }
            }
            // Every default route there is leaves through an interface that is not up.
            None => assert!(listed.iter().all(|route| route.link.is_none_or(|index| !links::get(index).is_ok_and(|link| link.running))), "{listed:#?}"),
        }
    }
}

/// The systems that have one default route for each family and no more: the host's own is
/// taken away and put back. The machines these tests run on are reached over a network they
/// are on directly.
#[test]
#[ignore = "changes the routes"]
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "illumos"))]
fn the_default_route_is_followed() {
    let mut monitor = Monitor::builder().build().unwrap();
    let default = routes::list().unwrap().into_iter().find(|route| route.is_default() && route.destination.addr().is_ipv4()).expect("a default route for IPv4");
    assert_eq!(default_of(&monitor, Family::V4), Some((default.link.unwrap(), default.gateway)));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(monitor.poll_changed(&mut cx).is_pending());
    routes::remove(&default).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V4), None);
    routes::add(&Route::new(default.destination).gateway(default.gateway.expect("a router")).link(default.link.unwrap())).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V4), Some((default.link.unwrap(), default.gateway)));
    // Leaving the interface out leaves the host without a default route.
    let without = Monitor::builder().exclude(default.link.unwrap()).build().unwrap();
    assert_eq!(default_of(&without, Family::V4), None);
}

/// The Apple systems keep, besides the default route, one for the packets bound to each
/// interface: with every other interface left out, such a route of the test's own is the
/// default route.
#[test]
#[ignore = "creates an interface and changes the routes"]
#[cfg(target_vendor = "apple")]
fn the_default_route_is_followed() {
    let mut monitor = links::list().unwrap().iter().fold(Monitor::builder(), |builder, link| builder.exclude(link.index)).build().unwrap();
    assert_eq!((default_of(&monitor, Family::V4), default_of(&monitor, Family::V6)), (None, None));
    let device = tun("hostnet-first", "10.97.10.1/24", "fd97:10::1/64");
    let index = device.index();
    let bound = Route::new(net("0.0.0.0/0")).link(index).table(index);
    routes::add(&bound).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V4), Some((index, None)));
    routes::remove(&bound).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V4), None);
    routes::add(&Route::new(net("::/0")).link(index).table(index)).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V6), Some((index, None)));
    drop(device);
    await_changed(&mut monitor);
    assert_eq!((default_of(&monitor, Family::V4), default_of(&monitor, Family::V6)), (None, None));
}

#[test]
#[ignore = "creates interfaces and changes the routes"]
#[cfg(any(target_os = "linux", target_os = "android", windows))]
fn the_default_route_is_followed() {
    // Every interface the host has is left out, so that the default routes are the test's own.
    let mut monitor = links::list().unwrap().iter().fold(Monitor::builder(), |builder, link| builder.exclude(link.index)).build().unwrap();
    assert_eq!((default_of(&monitor, Family::V4), default_of(&monitor, Family::V6)), (None, None));

    let first = tun("hostnet-first", "10.97.10.1/24", "fd97:10::1/64");
    let second = tun("hostnet-second", "10.97.11.1/24", "fd97:11::1/64");
    // The monitor has an interface once it was told of it.
    let start = Instant::now();
    while !monitor.links().iter().any(|link| link.index == second.index()) || monitor.link(first.index()).is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", monitor.links());
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(monitor.link(first.index()).unwrap().name, first.name().unwrap());

    routes::add(&Route::new(net("0.0.0.0/0")).link(first.index()).metric(700)).unwrap();
    await_changed(&mut monitor);
    assert_eq!((default_of(&monitor, Family::V4), default_of(&monitor, Family::V6)), (Some((first.index(), None)), None));

    routes::add(&Route::new(net("::/0")).link(first.index()).gateway(ip("fd97:10::2")).metric(700)).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V6), Some((first.index(), Some(ip("fd97:10::2")))));

    // A cheaper route through another interface takes over, and gives the place back when its
    // interface goes down or away.
    let mut other = monitor.clone();
    routes::add(&Route::new(net("0.0.0.0/0")).link(second.index()).gateway(ip("10.97.11.2")).metric(600)).unwrap();
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V4), Some((second.index(), Some(ip("10.97.11.2")))));
    if DOWN {
        links::set_up(second.index(), false).unwrap();
    } else {
        drop(second);
    }
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V4), Some((first.index(), None)));

    // The clone was not told so far, and is as up to date: what it last reported is what the
    // host has again, which is no change.
    assert_eq!(default_of(&other, Family::V4), Some((first.index(), None)));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(other.poll_changed(&mut cx).is_pending());

    drop(first);
    await_changed(&mut monitor);
    await_changed(&mut other);
    for monitor in [&monitor, &other] {
        assert_eq!((default_of(monitor, Family::V4), default_of(monitor, Family::V6)), (None, None));
    }
}

/// The policy rules of Linux, and the tables besides the main one that they lead to.
#[cfg(any(target_os = "linux", target_os = "android"))]
// A list of ranges of users may hold one range.
#[allow(clippy::single_range_in_vec_init)]
mod policy {
    use hostnet::Divert;
    use hostnet::routes::{Kind, Lookup, Origin};
    use hostnet::rules::{self, Action, Rule};

    use super::*;

    /// A table no system uses on its own.
    const TABLE: u32 = 29_701;

    #[test]
    fn the_rules_every_system_has_are_listed() {
        let all = rules::list().unwrap();
        for family in [Family::V4, Family::V6] {
            assert!(all.iter().any(|rule| rule.family == family && rule.action == Action::Table(routes::MAIN)), "{all:#?}");
        }
        let places: Vec<_> = all.iter().map(|rule| (rule.family, rule.priority)).collect();
        assert!(places.is_sorted(), "{places:?}");
    }

    #[test]
    #[ignore = "changes the rules"]
    fn rules_are_added_and_removed() {
        let plain = Rule::new(Family::V4, 29_700, Action::Table(TABLE)).mark(0x97, 0xff).origin(97);
        let full = Rule::new(Family::V6, 29_701, Action::Table(TABLE))
            .inverted()
            .from(net("fd97:8::/64"))
            .to(net("2001:db8::/32"))
            .input("lo")
            .users(1000..=1999)
            .protocol(6)
            .source_ports(1024..=65534)
            .destination_ports(443..=443)
            .suppress_prefix_length(0);
        let others = [
            Rule::new(Family::V4, 29_702, Action::Goto(29_705)).output("lo"),
            Rule::new(Family::V4, 29_703, Action::Unreachable).to(net("192.0.2.192/27")),
            Rule::new(Family::V4, 29_704, Action::Blackhole).to(net("192.0.2.192/27")),
            Rule::new(Family::V4, 29_705, Action::Nop),
            Rule::new(Family::V6, 29_706, Action::Prohibit).to(net("2001:db8:1::/48")),
        ];
        // A kernel that does not know a condition refuses the rule that names it, and keeps
        // nothing of it.
        let known = |rule: &&Rule| rules_whole() || (rule.origin == 0 && rule.protocol.is_none() && rule.source_ports.is_none() && rule.destination_ports.is_none());
        let (all, unknown): (Vec<&Rule>, Vec<&Rule>) = [&plain, &full].into_iter().chain(&others).partition(known);
        for rule in &unknown {
            let refused = rules::add(rule).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{refused}");
        }
        // A target has to be there before the rule that goes on with it.
        for rule in all.iter().rev() {
            rules::add(rule).unwrap();
        }
        let listed = rules::list().unwrap();
        for rule in &all {
            assert!(listed.contains(rule), "{rule:#?} is not among {listed:#?}");
        }
        let again = rules::add(all[0]).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists, "{again}");
        for rule in &all {
            rules::remove(rule).unwrap();
        }
        let listed = rules::list().unwrap();
        assert!(!listed.iter().any(|rule| (29_700..=29_706).contains(&rule.priority)), "{listed:#?}");
        let gone = rules::remove(all[0]).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
    }

    #[test]
    #[ignore = "creates an interface and changes the rules"]
    fn a_lookup_follows_the_rules() {
        let device = tun("hostnet-policy", "10.97.9.1/24", "fd97:9::1/64");
        let index = device.index();
        for (family, destination, inside, own) in
            [(Family::V4, "192.0.2.224/28", "192.0.2.233", "10.97.9.1"), (Family::V6, "2001:db8:104::/48", "2001:db8:104::9", "fd97:9::1")]
        {
            let route = Route::new(net(destination)).link(index).table(TABLE).origin(Origin::Other(97)).metric(7).mtu(1340);
            routes::add(&route).unwrap();
            let listed: Vec<Route> = routes::list().unwrap().into_iter().filter(|route| route.table == TABLE && route.destination == net(destination)).collect();
            assert_eq!(listed.len(), 1, "{listed:?}");
            assert_eq!((listed[0].origin, listed[0].metric, listed[0].mtu, listed[0].link), (Origin::Other(97), 7, Some(1340), Some(index)));

            // Android looks every packet of the host up by rules of its own, which those of the
            // test come before.
            let first = if cfg!(target_os = "android") { 9_710 } else { 29_710 };
            let marked = Rule::new(family, first, Action::Table(TABLE)).mark(0x97, 0xff);
            let user = Rule::new(family, first + 1, Action::Table(TABLE)).users(29_797..=29_797);
            rules::add(&marked).unwrap();
            rules::add(&user).unwrap();
            // Without the mark and as another user, the table is not looked at.
            let plain = routes::lookup(ip(inside));
            assert!(plain.as_ref().map_or(true, |route| route.link != Some(index)), "{plain:?}");
            for lookup in [Lookup::new(ip(inside)).mark(0x97), Lookup::new(ip(inside)).uid(29_797)] {
                let by = lookup.run().unwrap();
                assert_eq!((by.table, by.destination, by.link, by.source), (TABLE, net(destination), Some(index), Some(ip(own))), "{by:?}");
            }
            rules::remove(&marked).unwrap();
            rules::remove(&user).unwrap();

            // A route that drops packets is no way to a destination.
            routes::replace(&Route::new(net(destination)).table(TABLE).kind(Kind::Unreachable).metric(7)).unwrap();
            rules::add(&marked).unwrap();
            let dropped = Lookup::new(ip(inside)).mark(0x97).run().unwrap_err();
            assert_eq!(dropped.kind(), io::ErrorKind::NetworkUnreachable, "{dropped}");
            rules::remove(&marked).unwrap();
            routes::remove(&Route::new(net(destination)).table(TABLE).kind(Kind::Unreachable).metric(7)).unwrap();
        }
    }

    /// The numbers the tests install with, which no system uses on its own. The rules of
    /// Android begin at 10000 and send a connection of an application to its network before
    /// they are through; what is to carry it comes before them.
    const DIVERT_TABLE: u32 = 29_702;
    const DIVERT_PRIORITY: u32 = if cfg!(target_os = "android") { 9_800 } else { 29_800 };
    /// The mark of what is set apart. Android reads a network out of the lower bits of a
    /// mark, and leaves eight bits from the 21st to whoever wants them.
    const MARK: u32 = if cfg!(target_os = "android") { 0x97 << 21 } else { 0x97 };
    const MASK: u32 = if cfg!(target_os = "android") { 0xff << 21 } else { 0xff };

    /// The rules an installation of the tests made.
    fn installed_rules() -> Vec<Rule> {
        rules::list().unwrap().into_iter().filter(|rule| (DIVERT_PRIORITY..DIVERT_PRIORITY + 10).contains(&rule.priority)).collect()
    }

    /// The routes an installation of the tests made.
    fn installed_routes() -> Vec<Route> {
        routes::list().unwrap().into_iter().filter(|route| route.table == DIVERT_TABLE).collect()
    }

    fn state_file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("hostnet-test-{}-{name}", std::process::id()))
    }

    /// The interface that packets left through before anything was installed, for each
    /// family. Where the host has no IPv6 default route, the test makes one through an
    /// interface of its own, which is returned to be kept.
    fn uplinks(but: u32) -> ([u32; 2], Option<xtun::Device<xtun::Ip>>) {
        let monitor = Monitor::builder().exclude(but).build().unwrap();
        let v4 = monitor.default_route(Family::V4).expect("a default route for IPv4").link;
        match monitor.default_route(Family::V6) {
            Some(route) => ([v4, route.link], None),
            None => {
                let uplink = tun("hostnet-uplink", "10.97.29.1/24", "fd97:29::1/64");
                routes::add(&Route::new(net("::/0")).link(uplink.index()).metric(4000)).unwrap();
                ([v4, uplink.index()], Some(uplink))
            }
        }
    }

    #[test]
    #[ignore = "creates interfaces and changes the rules"]
    fn traffic_goes_into_the_interface_and_what_is_set_apart_does_not() {
        let (device, mut reader) = tun_read("hostnet-divert", "10.97.20.1/24", "fd97:20::1/64");
        let index = device.index();
        let ([up4, up6], _uplink) = uplinks(index);
        let state = state_file("divert");
        let builder = Divert::builder(index)
            .include(&[net("0.0.0.0/0"), net("::/0")])
            .exclude(&[net("203.0.113.128/25"), net("2001:db8:105::/48")])
            .mark(MARK, MASK)
            .exclude_users(&[29_797..=29_797])
            .table(DIVERT_TABLE)
            .priority(DIVERT_PRIORITY)
            .state(&state);
        let Some(divert) = installed(builder) else { return };
        assert!(state.exists());

        for (inside, excluded, own, up) in
            [("203.0.113.9", "203.0.113.137", "10.97.20.1", up4), ("2001:db8:113::9", "2001:db8:105::9", "fd97:20::1", up6)]
        {
            let by = routes::lookup(ip(inside)).unwrap();
            assert_eq!((by.link, by.table, by.source), (Some(index), DIVERT_TABLE, Some(ip(own))), "{by:?}");
            // What is set apart goes as before: the mark, a socket bound to another
            // interface, an excluded user, an excluded destination.
            for lookup in [Lookup::new(ip(inside)).mark(MARK), Lookup::new(ip(inside)).link(up), Lookup::new(ip(inside)).uid(29_797), Lookup::new(ip(excluded))] {
                let by = lookup.run().unwrap();
                assert_eq!(by.link, Some(up), "{lookup:?}: {by:?}");
            }
            // A packet from an address of the interface stays in it.
            assert_eq!(Lookup::new(ip(inside)).source(ip(own)).run().unwrap().link, Some(index));

            let target = SocketAddr::new(ip(inside), 4001);
            assert!(arrives(&mut reader, &udp(target), target));
            let marked = udp(target);
            socket::set_mark(&marked, MARK).unwrap();
            assert_eq!(socket::mark(&marked).unwrap(), MARK);
            assert!(!arrives(&mut reader, &marked, SocketAddr::new(ip(inside), 4002)));
            let bound = udp(target);
            socket::bind_link(&bound, up).unwrap();
            assert!(!arrives(&mut reader, &bound, SocketAddr::new(ip(inside), 4003)));
            assert!(!arrives(&mut reader, &udp(target), SocketAddr::new(ip(excluded), 4004)));
        }
        // The network the host is on directly is reached as before.
        let uplink = links::get(up4).unwrap();
        if let Some(IpNet::V4(subnet)) = uplink.addresses.iter().map(|address| address.net).find(|net| net.addr().is_ipv4() && net.prefix_len() < 31) {
            let neighbor = subnet.hosts().find(|host| *host != subnet.addr()).unwrap();
            assert_eq!(routes::lookup(IpAddr::V4(neighbor)).unwrap().link, Some(up4));
        }

        divert.remove().unwrap();
        assert_eq!((installed_rules(), installed_routes()), (vec![], vec![]));
        assert!(!state.exists());
        assert_eq!(routes::lookup(ip("203.0.113.9")).unwrap().link, Some(up4));
    }

    /// Waits until `met` holds.
    fn until(what: &str, met: impl Fn() -> bool) {
        let start = Instant::now();
        while !met() {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}: rules {:#?}", installed_rules());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    #[ignore = "creates interfaces and changes the rules"]
    fn what_is_installed_is_kept_and_what_was_left_behind_is_removed() {
        let device = tun("hostnet-kept", "10.97.23.1/24", "fd97:23::1/64");
        let index = device.index();
        let state = state_file("kept");
        let builder = || {
            Divert::builder(index).include(&[net("0.0.0.0/0"), net("::/0")]).table(DIVERT_TABLE).priority(DIVERT_PRIORITY).state(&state)
        };
        let Some(divert) = installed(builder()) else { return };
        let rules = installed_rules();
        let routes = installed_routes();
        assert_eq!(routes.len(), 2, "{routes:?}");

        // A rule that something else removes comes back.
        let unsourced = rules.iter().find(|rule| rule.from == Some(net("0.0.0.0/32"))).expect("the rule for packets without a source");
        rules::remove(unsourced).unwrap();
        until("the removed rule is back", || installed_rules() == rules);

        // The rules follow the addresses of the interface.
        let from_new = |rules: &[Rule]| rules.iter().any(|rule| rule.from == Some(net("10.97.24.0/24")));
        links::add_address(index, &Address::new(net("10.97.24.1/24"))).unwrap();
        until("a rule for the new address", || from_new(&installed_rules()));
        links::remove_address(index, net("10.97.24.1/24")).unwrap();
        until("no rule for the address that is gone", || installed_rules() == rules);

        // What a program that ended without removing anything leaves behind: its rules, its
        // routes and its file. The next installation starts over, with other numbers too.
        let file = std::fs::read(&state).unwrap();
        divert.remove().unwrap();
        for route in &routes {
            routes::add(route).unwrap();
        }
        for rule in rules.iter().rev() {
            rules::add(rule).unwrap();
        }
        std::fs::write(&state, file).unwrap();
        let other = builder().table(DIVERT_TABLE + 1).priority(DIVERT_PRIORITY + 20).install().unwrap();
        assert_eq!((installed_rules(), installed_routes()), (vec![], vec![]));
        other.remove().unwrap();
        let again = builder().install().unwrap();
        assert_eq!((installed_rules(), installed_routes()), (rules.clone(), routes));

        // Without its interface, nothing is carried and nothing stays.
        drop(device);
        until("no rules without the interface", || installed_rules().is_empty());
        assert_eq!(installed_routes(), []);
        again.remove().unwrap();
        assert!(!state.exists());
    }

    #[test]
    #[ignore = "creates interfaces and changes the rules"]
    fn a_family_that_is_not_carried_is_refused_when_strict() {
        let device = tun("hostnet-strict", "10.97.25.1/24", "fd97:25::1/64");
        let index = device.index();
        let ([_, up6], _uplink) = uplinks(index);
        let builder = || Divert::builder(index).include(&[net("0.0.0.0/0")]).mark(MARK, MASK).table(DIVERT_TABLE).priority(DIVERT_PRIORITY);
        let Some(loose) = installed(builder()) else { return };
        assert_eq!(routes::lookup(ip("2001:db8:113::9")).unwrap().link, Some(up6));
        assert!(!installed_rules().iter().any(|rule| rule.family == Family::V6));
        loose.remove().unwrap();

        let strict = builder().strict(true).install().unwrap();
        assert_eq!(routes::lookup(ip("203.0.113.9")).unwrap().link, Some(index));
        let refused = routes::lookup(ip("2001:db8:113::9")).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::NetworkUnreachable, "{refused}");
        assert_eq!(Lookup::new(ip("2001:db8:113::9")).mark(MARK).run().unwrap().link, Some(up6));
        strict.remove().unwrap();
        assert_eq!(routes::lookup(ip("2001:db8:113::9")).unwrap().link, Some(up6));
    }

    #[test]
    #[ignore = "creates interfaces and changes the rules"]
    fn users_inputs_and_ports_choose_what_is_carried() {
        let device = tun("hostnet-choose", "10.97.26.1/24", "fd97:26::1/64");
        let index = device.index();
        let input = tun("hostnet-input", "10.97.27.1/24", "fd97:27::1/64");
        let other = tun("hostnet-other", "10.97.28.1/24", "fd97:28::1/64");
        let ([up4, _], _uplink) = uplinks(index);
        let builder = Divert::builder(index)
            .include(&[net("0.0.0.0/0")])
            .include_users(&[0..=0, 29_790..=29_795])
            .exclude_users(&[29_793..=29_793])
            .include_inputs(&[&input.name().unwrap()])
            .past_local_routes(&[53])
            .table(DIVERT_TABLE)
            .priority(DIVERT_PRIORITY);
        let Some(divert) = installed(builder) else { return };
        let through = |lookup: Lookup| lookup.run().unwrap_or_else(|error| panic!("{lookup:?}: {error}")).link;
        let outside = ip("203.0.113.9");
        // A host that forwards nothing has no route for a packet that comes in to go on.
        for name in [input.name().unwrap(), other.name().unwrap()] {
            std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/forwarding"), "1").unwrap();
        }
        assert_eq!(through(Lookup::new(outside)), Some(index));
        assert_eq!(through(Lookup::new(outside).uid(29_791)), Some(index));
        assert_eq!(through(Lookup::new(outside).uid(29_793)), Some(up4));
        assert_eq!(through(Lookup::new(outside).uid(29_796)), Some(up4));
        assert_eq!(through(Lookup::new(outside).uid(1000)), Some(up4));
        // Of what the host forwards, only what one interface brings is carried.
        let forwarded = |from: &str, input: u32| through(Lookup::new(outside).source(ip(from)).input(input));
        assert_eq!(forwarded("10.97.27.2", input.index()), Some(index));
        if cfg!(target_os = "android") {
            // Android forwards for the interfaces it shares its network with, and has no
            // route for what another interface brings.
            let refused = Lookup::new(outside).source(ip("10.97.28.2")).input(other.index()).run().unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::NetworkUnreachable, "{refused}");
        } else {
            assert_eq!(forwarded("10.97.28.2", other.index()), Some(up4));
        }
        // A neighbor of the host is reached as before, but for the port that passes the
        // local routes.
        let neighbor = ip("10.97.28.2");
        assert_eq!(through(Lookup::new(neighbor)), Some(other.index()));
        // Android keeps the routes to its neighbors in tables of their own, and the tests
        // reach theirs by a rule that comes before every other: there, no port passes it.
        let past = if cfg!(target_os = "android") { other.index() } else { index };
        assert_eq!(through(Lookup::new(neighbor).port(Protocol::Udp, 53)), Some(past));
        assert_eq!(through(Lookup::new(neighbor).port(Protocol::Udp, 54)), Some(other.index()));
        divert.remove().unwrap();
        assert_eq!(installed_rules(), []);
    }

    #[test]
    #[ignore = "creates an interface, changes the rules and installs a table of nftables"]
    fn connections_are_handed_to_a_listener_of_the_host() {
        let device = tun("hostnet-redir", "10.97.42.1/24", "fd97:42::1/64");
        // A socket of IPv6 that takes IPv4 too, as Linux makes them.
        let listener = TcpListener::bind("[::]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = state_file("redirect");
        let builder = || {
            Divert::builder(device.index())
                .include(&[net("203.0.113.0/26"), net("2001:db8:40::/46")])
                .redirect(port, "hostnet-test")
                .table(DIVERT_TABLE)
                .priority(DIVERT_PRIORITY)
                .state(&state)
        };
        let Some(divert) = installed(builder()) else { return };
        listener.set_nonblocking(true).unwrap();
        let handed = |to: &str| {
            let to: SocketAddr = to.parse().unwrap();
            let client = TcpStream::connect_timeout(&to, Duration::from_secs(5)).unwrap();
            let start = Instant::now();
            let (server, from) = loop {
                match listener.accept() {
                    Ok(accepted) => break accepted,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < Duration::from_secs(5), "the connection to {to} did not come to the listener");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            assert_eq!(socket::original_destination(&server).unwrap(), to);
            assert_eq!((client.peer_addr().unwrap(), from.port()), (to, client.local_addr().unwrap().port()));
        };
        handed("203.0.113.9:8080");
        // The kernels of Android hand on connections of IPv4 only.
        if cfg!(not(target_os = "android")) {
            handed("[2001:db8:40::9]:8443");
        }
        divert.remove().unwrap();
        // The table goes with what made it, and is made again.
        let again = builder().install().unwrap();
        handed("203.0.113.10:8080");
        again.remove().unwrap();
        // Without the table, a connection goes wherever the routes take it, and the listener
        // hears nothing of it.
        let _ = TcpStream::connect_timeout(&"203.0.113.9:8080".parse().unwrap(), Duration::from_millis(300));
        assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    #[ignore = "changes the rules"]
    fn changes_of_rules_are_told() {
        let mut watcher = rules::watch().unwrap();
        assert_eq!(watcher.snapshot(), rules::list().unwrap());
        let rule = Rule::new(Family::V4, 29_720, Action::Table(TABLE)).mark(0x97, 0xff);
        rules::add(&rule).unwrap();
        let added = await_change(&mut watcher, "the new rule", |change| match change {
            Change::Added(added) if added.priority == 29_720 => Some(added),
            _ => None,
        });
        assert_eq!(added, rule);
        rules::remove(&rule).unwrap();
        let removed = await_change(&mut watcher, "the removed rule", |change| match change {
            Change::Removed(removed) if removed.priority == 29_720 => Some(removed),
            _ => None,
        });
        assert_eq!(removed, rule);
        assert_eq!(watcher.snapshot(), rules::list().unwrap());
    }
}

/// What a command of the system prints, for a look at the settings through the system's own
/// tools.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn printed(program: &str, arguments: &[&str]) -> String {
    let ran = std::process::Command::new(program).args(arguments).output().unwrap_or_else(|error| panic!("{program}: {error}"));
    format!("{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr))
}

/// What no system can be given, and what each system keeps no resolvers for.
#[test]
fn a_setting_that_cannot_be_kept_is_refused() {
    use hostnet::resolvers::Setting;

    let servers = [ip("192.0.2.53")];
    let refused = |link: Option<u32>, setting: Setting| resolvers::set(link, &setting).unwrap_err().kind();
    assert_eq!(refused(None, Setting::new(&[])), io::ErrorKind::InvalidInput);
    assert_eq!(refused(None, Setting::new(&servers).search(&["two words"])), io::ErrorKind::InvalidInput);
    assert_eq!(refused(Some(1), Setting::new(&servers).domains(&[""])), io::ErrorKind::InvalidInput);
    // Windows and macOS keep resolvers for interfaces alone.
    if cfg!(any(windows, target_os = "macos")) {
        assert_eq!(refused(None, Setting::new(&servers)), io::ErrorKind::Unsupported);
    }
    // The systems with a file keep those of the host, for every name.
    if cfg!(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd", target_os = "illumos")) {
        assert_eq!(refused(None, Setting::new(&servers).domains(&["hostnet-test.invalid"])), io::ErrorKind::Unsupported);
    }
    if cfg!(any(target_os = "freebsd", target_os = "netbsd", target_os = "illumos")) {
        assert_eq!(refused(Some(1), Setting::new(&servers)), io::ErrorKind::Unsupported);
    }
    // OpenBSD writes its file from the resolvers of its interfaces, which come alone.
    if cfg!(target_os = "openbsd") {
        assert_eq!(refused(None, Setting::new(&servers)), io::ErrorKind::Unsupported);
        assert_eq!(refused(Some(1), Setting::new(&servers).search(&["one.example"])), io::ErrorKind::Unsupported);
        assert_eq!(refused(Some(1), Setting::new(&servers).domains(&["hostnet-test.invalid"])), io::ErrorKind::Unsupported);
    }
    // Android and iOS take resolvers from the application that owns an interface.
    if cfg!(any(target_os = "android", target_os = "ios")) {
        assert_eq!(refused(None, Setting::new(&servers)), io::ErrorKind::Unsupported);
        assert_eq!(refused(Some(1), Setting::new(&servers)), io::ErrorKind::Unsupported);
    }
}

/// The store of macOS takes changes from the administrator alone.
#[test]
#[cfg(target_os = "macos")]
fn the_resolvers_of_an_interface_are_set_by_the_administrator_alone() {
    use hostnet::resolvers::Setting;

    // SAFETY: the call takes nothing and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let loopback = links::list().unwrap().into_iter().find(|link| link.kind == Kind::Loopback).unwrap();
    let refused = resolvers::set(Some(loopback.index), &Setting::new(&[ip("192.0.2.53")]).domains(&["hostnet-test.invalid"])).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
}

/// The systems that keep the resolvers of the host in a file: the file is replaced, and the
/// one that was there comes back, also after a run that ended without putting it back.
#[test]
#[ignore = "changes the resolvers of the host"]
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd", target_os = "illumos"))]
fn the_resolvers_of_the_host_are_set_and_put_back() {
    use hostnet::resolvers::Setting;

    const FILE: &str = "/etc/resolv.conf";
    let before = std::fs::read(FILE).ok();
    let listed = resolvers::list().unwrap();
    let beside = || {
        let mut names: Vec<String> = std::fs::read_dir("/etc").unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).filter(|name| name.starts_with("resolv.conf.hostnet")).collect();
        names.sort();
        names
    };
    let mut watcher = resolvers::watch().unwrap();
    let first = Setting::new(&[ip("192.0.2.53"), ip("2001:db8::53")]).search(&["one.example", "two.example"]);
    let asked = |setting: &Setting| {
        let listed = resolvers::list().unwrap();
        listed.len() == 1 && listed[0].link.is_none() && listed[0].servers == setting.servers && listed[0].search == setting.search
    };

    let kept = resolvers::set(None, &first).unwrap();
    assert!(asked(&first), "{:?}", resolvers::list().unwrap());
    assert_eq!(beside(), ["resolv.conf.hostnet-kept"]);
    let told = await_change(&mut watcher, "the resolvers that were set", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if new.servers == first.servers => Some(new),
        _ => None,
    });
    assert_eq!((told.link, &told.search), (None, &first.search));
    kept.remove().unwrap();
    assert_eq!(std::fs::read(FILE).ok(), before);
    assert_eq!((resolvers::list().unwrap(), beside()), (listed.clone(), vec![]));

    // A run that ends without putting the file back leaves its own in place; the next
    // setting starts from the file that was there before both.
    std::mem::forget(resolvers::set(None, &first).unwrap());
    let second = Setting::new(&[ip("198.51.100.53")]);
    let kept = resolvers::set(None, &second).unwrap();
    assert!(asked(&second), "{:?}", resolvers::list().unwrap());
    drop(kept);
    assert_eq!(std::fs::read(FILE).ok(), before);
    assert_eq!((resolvers::list().unwrap(), beside()), (listed, vec![]));
}

/// OpenBSD writes the resolvers of the host itself, those proposed for an interface by hand
/// before the ones its network handed out.
#[test]
#[ignore = "creates an interface and changes its resolvers"]
#[cfg(target_os = "openbsd")]
fn the_resolvers_of_an_interface_are_set_and_put_back() {
    use hostnet::resolvers::Setting;

    let device = tun("hostnet-names", "10.97.47.1/24", "fd97:47::1/64");
    let before = resolvers::list().unwrap();
    let host = || resolvers::list().unwrap().into_iter().find(|resolvers| resolvers.link.is_none()).map(|resolvers| resolvers.servers).unwrap_or_default();
    let handed = host();
    let servers = [ip("192.0.2.53"), ip("2001:db8::53")];
    let settled = |what: &str, met: &dyn Fn(&[IpAddr]) -> bool| {
        let start = Instant::now();
        while !met(&host()) {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}: {:?}\n{}", host(), std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let mut watcher = resolvers::watch().unwrap();
    let kept = resolvers::set(Some(device.index()), &Setting::new(&servers)).unwrap();
    // The resolvers of the setting are asked first, and the others stay behind them.
    settled("the resolvers that were set come first", &|asked| {
        let place = |server: &IpAddr| asked.iter().position(|other| other == server);
        servers.iter().all(|server| place(server).is_some_and(|at| at < servers.len())) && handed.iter().all(|server| asked.contains(server))
    });
    await_change(&mut watcher, "the resolvers that were set", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if servers.iter().all(|server| new.servers.contains(server)) => Some(()),
        _ => None,
    });
    kept.remove().unwrap();
    settled("the resolvers are those from before", &|asked| asked == handed.as_slice());
    assert_eq!(resolvers::list().unwrap(), before);
}

/// Windows keeps resolvers for each interface, and rules for the names under a domain.
#[test]
#[ignore = "creates an interface and changes its resolvers"]
#[cfg(windows)]
fn the_resolvers_of_an_interface_are_set_and_put_back() {
    use hostnet::resolvers::{Resolvers, Setting};

    let device = tun("hostnet-names", "10.97.47.1/24", "fd97:47::1/64");
    let index = device.index();
    let of_interface = || resolvers::list().unwrap().into_iter().find(|resolvers| resolvers.link == Some(index));
    let shown = || printed("powershell", &["-NoProfile", "-Command", &format!("(Get-DnsClientServerAddress -InterfaceIndex {index}).ServerAddresses")]);
    let rules = || printed("powershell", &["-NoProfile", "-Command", "Get-DnsClientNrptRule | Format-List Name,Namespace,NameServers"]);
    assert_eq!(of_interface(), None);
    assert!(!rules().contains("hostnet-test.invalid"));

    // Resolvers for every name are the interface's own.
    let mut watcher = resolvers::watch().unwrap();
    let servers = [ip("192.0.2.53"), ip("2001:db8::53")];
    let kept = resolvers::set(Some(index), &Setting::new(&servers).search(&["one.example"])).unwrap();
    let told = await_change(&mut watcher, "the resolvers that were set", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if new.link == Some(index) && new.servers.len() == 2 => Some(new),
        _ => None,
    });
    assert!(servers.iter().all(|server| told.servers.contains(server)) && told.domains.is_empty(), "{told:?}");
    assert_eq!(of_interface().map(|resolvers| resolvers.servers.len()), Some(2));
    assert!(shown().contains("192.0.2.53") && shown().contains("2001:db8::53"), "{}", shown());
    kept.remove().unwrap();
    assert_eq!(of_interface(), None);
    assert!(!shown().contains("192.0.2.53"), "{}", shown());

    // Resolvers for the names under a domain are a rule, and the interface keeps its own.
    // A rule that a run left behind is the one the next run replaces.
    let split = |server: &str| Setting::new(&[ip(server)]).domains(&["hostnet-test.invalid"]);
    std::mem::forget(resolvers::set(Some(index), &split("192.0.2.53")).unwrap());
    assert!(rules().contains(".hostnet-test.invalid") && rules().contains("192.0.2.53"), "{}", rules());
    let kept = resolvers::set(Some(index), &split("192.0.2.54")).unwrap();
    assert!(rules().contains(".hostnet-test.invalid") && rules().contains("192.0.2.54") && !rules().contains("192.0.2.53"), "{}", rules());
    assert_eq!(of_interface(), None);
    // A rule is of the host, whatever interface it was set for.
    let ruled = Resolvers::new(None, &[ip("192.0.2.54")]).domains(&["hostnet-test.invalid"]);
    assert!(resolvers::list().unwrap().contains(&ruled), "{:?}", resolvers::list().unwrap());
    await_change(&mut watcher, "the rule that was set", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if new == ruled => Some(()),
        _ => None,
    });
    drop(kept);
    assert!(!rules().contains("hostnet-test.invalid"), "{}", rules());
    await_change(&mut watcher, "the rule that was removed", |change| match change {
        Change::Removed(old) if old == ruled => Some(()),
        _ => None,
    });
}

/// macOS keeps resolvers for each network service. The test's are for the names under a
/// domain nobody has, so that the host goes on asking as it did.
#[test]
#[ignore = "creates an interface and changes its resolvers"]
#[cfg(target_os = "macos")]
fn the_resolvers_of_an_interface_are_set_and_put_back() {
    use hostnet::resolvers::{Resolvers, Setting};

    let device = tun("hostnet-names", "10.97.47.1/24", "fd97:47::1/64");
    let asked = || printed("scutil", &["--dns"]);
    assert!(!asked().contains("hostnet-test.invalid"));
    let mut watcher = resolvers::watch().unwrap();
    let setting = |server: &str| Setting::new(&[ip(server)]).domains(&["hostnet-test.invalid"]);
    // What a run left behind is what the next run writes over.
    std::mem::forget(resolvers::set(Some(device.index()), &setting("192.0.2.53")).unwrap());
    let kept = resolvers::set(Some(device.index()), &setting("192.0.2.54")).unwrap();
    let start = Instant::now();
    while !(asked().contains("hostnet-test.invalid") && asked().contains("192.0.2.54") && !asked().contains("192.0.2.53")) {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", asked());
        std::thread::sleep(Duration::from_millis(50));
    }
    // A service with resolvers alone is of the host, whatever interface it was set for.
    let set = Resolvers::new(None, &[ip("192.0.2.54")]).domains(&["hostnet-test.invalid"]);
    assert!(resolvers::list().unwrap().contains(&set), "{:?}", resolvers::list().unwrap());
    await_change(&mut watcher, "the resolvers that were set", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if new == set => Some(()),
        _ => None,
    });
    kept.remove().unwrap();
    let start = Instant::now();
    while asked().contains("hostnet-test.invalid") {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", asked());
        std::thread::sleep(Duration::from_millis(50));
    }
    await_change(&mut watcher, "the resolvers that were taken back", |change| match change {
        Change::Removed(old) if old == set => Some(()),
        _ => None,
    });
}

/// A Linux that runs systemd-resolved keeps resolvers for each interface.
#[test]
#[ignore = "creates an interface and changes its resolvers"]
#[cfg(all(target_os = "linux", feature = "resolved"))]
fn the_resolvers_of_an_interface_are_set_and_put_back() {
    use hostnet::resolvers::Setting;

    let device = tun("hostnet-names", "10.97.47.1/24", "fd97:47::1/64");
    let name = device.name().unwrap();
    let shown = |what: &str| printed("resolvectl", &[what, &name]);
    let servers = [ip("192.0.2.53"), ip("2001:db8::53")];

    // A host on which systemd-resolved does not run keeps resolvers for no interface.
    let runs = std::process::Command::new("resolvectl").arg("status").output().is_ok_and(|asked| asked.status.success());
    if !runs {
        let refused = resolvers::set(Some(device.index()), &Setting::new(&servers)).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{refused}");
        return;
    }
    // systemd-resolved before version 240 has no default route of its own for an interface,
    // and its tool no word for one.
    let routed = !shown("default-route").contains("Unknown operation");

    // Resolvers for the names under a domain.
    let kept = resolvers::set(Some(device.index()), &Setting::new(&servers).search(&["one.example"]).domains(&["hostnet-test.invalid"])).unwrap();
    assert!(shown("dns").contains("192.0.2.53") && shown("dns").contains("2001:db8::53"), "{}", shown("dns"));
    assert!(shown("domain").contains("~hostnet-test.invalid") && shown("domain").contains("one.example") && !shown("domain").contains("~."), "{}", shown("domain"));
    assert!(!routed || shown("default-route").contains("no"), "{}", shown("default-route"));

    // Resolvers for every name, in place of the others.
    let every = resolvers::set(Some(device.index()), &Setting::new(&servers[..1])).unwrap();
    std::mem::forget(kept);
    assert!(shown("dns").contains("192.0.2.53") && !shown("dns").contains("2001:db8::53"), "{}", shown("dns"));
    assert!(shown("domain").contains("~.") && !shown("domain").contains("hostnet-test.invalid"), "{}", shown("domain"));
    assert!(!routed || shown("default-route").contains("yes"), "{}", shown("default-route"));
    every.remove().unwrap();
    assert!(!shown("dns").contains("192.0.2.53") && !shown("domain").contains("~."), "{} {}", shown("dns"), shown("domain"));

    // An interface that is not there has no resolvers to be given.
    let index = device.index();
    drop(device);
    let gone = resolvers::set(Some(index), &Setting::new(&servers)).unwrap_err();
    assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
}

/// A host whose file names systemd-resolved is listed with what that keeps for each
/// interface, and with the domains whose names each is asked. The names under nobody's
/// domains are asked of an interface that takes them, and of an interface that keeps the
/// root before the others.
#[test]
#[ignore = "creates an interface and changes the resolvers of the host"]
#[cfg(all(target_os = "linux", feature = "resolved"))]
fn the_resolvers_systemd_resolved_keeps_are_listed_with_their_domains() {
    use hostnet::resolvers::{Resolvers, Setting};

    const FILE: &str = "/etc/resolv.conf";
    if !std::process::Command::new("resolvectl").arg("status").output().is_ok_and(|asked| asked.status.success()) {
        return;
    }
    let device = tun("hostnet-names", "10.97.47.1/24", "fd97:47::1/64");
    let (index, name) = (device.index(), device.name().unwrap());
    let servers = [ip("192.0.2.53"), ip("2001:db8::53")];
    let tell = |what: &str, value: &str| assert!(std::process::Command::new("resolvectl").args([what, &name, value]).status().unwrap().success(), "resolvectl {what} {name} {value}");
    // The tool of systemd-resolved before version 240 takes no empty list of domains: the
    // interface is given one over the bus.
    let unnamed = || {
        let asked = ["call", "org.freedesktop.resolve1", "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager", "SetLinkDomains", "ia(sb)", &index.to_string(), "0"];
        assert!(std::process::Command::new("busctl").args(asked).status().unwrap().success(), "busctl {asked:?}");
    };
    let of_interface = || resolvers::list().unwrap().into_iter().find(|resolvers| resolvers.link == Some(index));
    // systemd-resolved before version 240 has no default route of its own for an interface:
    // one takes the names under nobody's domains unless it keeps a domain for its names alone.
    let routed = !printed("resolvectl", &["default-route", &name]).contains("Unknown operation");
    let before = std::fs::read(FILE).ok();
    std::fs::write(FILE, "nameserver 127.0.0.53\n").unwrap();

    // The names under a domain to search are asked of the interface as those under its other
    // domains are.
    let kept = resolvers::set(Some(index), &Setting::new(&servers).search(&["one.example"]).domains(&["hostnet-test.invalid"])).unwrap();
    assert_eq!(of_interface(), Some(Resolvers::new(Some(index), &servers).search(&["one.example"]).domains(&["one.example", "hostnet-test.invalid"])));

    // systemd-resolved tells nobody that the domains of an interface changed.
    let mut watcher = resolvers::watch().unwrap();
    let mut told = |what: &str, wanted: Resolvers| {
        await_change(&mut watcher, what, |change| match change {
            Change::Added(new) | Change::Changed { new, .. } if new == wanted => Some(()),
            _ => None,
        });
        assert_eq!(of_interface(), Some(wanted));
    };
    tell("domain", "~changed-test.invalid");
    told("the domain that changed", Resolvers::new(Some(index), &servers).domains(&["changed-test.invalid"]));

    // An interface that takes the names under nobody's domains has the root behind its own.
    tell("domain", "one.example");
    if routed {
        tell("default-route", "yes");
    }
    told("the interface that takes the other names", Resolvers::new(Some(index), &servers).search(&["one.example"]).domains(&["one.example", "."]));

    // Without domains of its own it is asked every name, and once it takes the other names no
    // longer, no name at all: it has no resolvers to list then.
    unnamed();
    told("the interface without domains", Resolvers::new(Some(index), &servers));
    if routed {
        tell("default-route", "no");
        await_change(&mut watcher, "the interface that is asked no name", |change| match change {
            Change::Removed(old) if old == Resolvers::new(Some(index), &servers) => Some(()),
            _ => None,
        });
        assert_eq!(of_interface(), None);
    }

    // Resolvers for every name keep the root, and nobody else is asked the names under no
    // domain while they are there.
    kept.remove().unwrap();
    let every = resolvers::set(Some(index), &Setting::new(&servers[..1])).unwrap();
    await_change(&mut watcher, "the resolvers for every name", |change| match change {
        Change::Added(new) | Change::Changed { new, .. } if new == Resolvers::new(Some(index), &servers[..1]) => Some(()),
        _ => None,
    });
    let listed = resolvers::list().unwrap();
    assert!(listed.iter().all(|resolvers| resolvers.link == Some(index) || resolvers.domains.last().is_some_and(|last| last != ".")), "{listed:?}");
    every.remove().unwrap();
    assert_eq!(of_interface(), None);

    match before {
        Some(before) => std::fs::write(FILE, before).unwrap(),
        None => std::fs::remove_file(FILE).unwrap(),
    }
}

/// What a DHCP server is asked through has to be an interface a server knows by its address.
#[test]
#[ignore = "creates an interface"]
#[cfg(feature = "dhcp")]
fn an_interface_without_a_hardware_address_asks_no_dhcp_server() {
    let device = tun("hostnet-asks", "10.97.48.1/24", "fd97:48::1/64");
    let refused = resolvers::dhcp(device.index(), Duration::from_secs(1)).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    assert!(resolvers::dhcp(987_654, Duration::from_secs(1)).is_err());
}

/// The machines of the tests are on networks with a DHCP server: the one of the emulator
/// they run in, or the one of the program that runs the Windows machine.
#[test]
#[ignore = "asks the DHCP server of the network"]
#[cfg(all(feature = "dhcp", any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "android", windows)))]
fn a_dhcp_server_tells_the_resolvers_it_hands_out() {
    let uplink = Monitor::builder().build().unwrap().default_route(Family::V4).expect("a default route for IPv4").link;
    let handed = resolvers::dhcp(uplink, Duration::from_secs(10)).unwrap();
    assert_eq!(handed.link, Some(uplink));
    assert!(!handed.servers.is_empty() && handed.servers.iter().all(IpAddr::is_ipv4), "{handed:?}");
    // The host was given the same resolvers by the same server. Android keeps what it was
    // given to itself; its emulator hands out one resolver.
    if cfg!(target_os = "android") {
        assert_eq!(handed.servers, [ip("10.0.2.3")]);
    } else {
        let listed = resolvers::list().unwrap();
        assert!(listed.iter().any(|resolvers| handed.servers.iter().any(|server| resolvers.servers.contains(server))), "{handed:?} and {listed:?}");
    }
}

/// A Mac is on whatever network its user is on. Where that network has a DHCP server, the
/// server tells resolvers of IPv4; where it has none, nothing answers.
#[test]
#[ignore = "asks the DHCP server of the network"]
#[cfg(all(feature = "dhcp", target_os = "macos"))]
fn the_dhcp_server_of_the_network_is_asked() {
    let uplink = Monitor::builder().build().unwrap().default_route(Family::V4).expect("a default route for IPv4").link;
    match resolvers::dhcp(uplink, Duration::from_secs(5)) {
        Ok(handed) => {
            println!("the DHCP server hands out {handed:?}");
            assert_eq!(handed.link, Some(uplink));
            assert!(!handed.servers.is_empty() && handed.servers.iter().all(IpAddr::is_ipv4), "{handed:?}");
        }
        Err(unanswered) => {
            println!("no DHCP server answered: {unanswered}");
            assert_eq!(unanswered.kind(), io::ErrorKind::TimedOut, "{unanswered}");
        }
    }
}

/// A network without a DHCP server, as the one of a container is, answers nothing.
#[test]
#[ignore = "asks the DHCP server of the network"]
#[cfg(all(feature = "dhcp", target_os = "linux"))]
fn a_network_without_a_dhcp_server_answers_nothing() {
    let uplink = Monitor::builder().build().unwrap().default_route(Family::V4).expect("a default route for IPv4").link;
    let start = Instant::now();
    let unanswered = resolvers::dhcp(uplink, Duration::from_millis(2500)).unwrap_err();
    assert_eq!(unanswered.kind(), io::ErrorKind::TimedOut, "{unanswered}");
    assert!(start.elapsed() >= Duration::from_millis(2500) && start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
}

/// The packet filter of macOS, FreeBSD and OpenBSD has nothing to tell of a connection it
/// did not redirect, and tells nobody who may not open its device.
#[test]
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
fn a_connection_nobody_redirected_was_going_nowhere_else() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    for end in [&client, &server] {
        let untold = socket::original_destination(end).unwrap_err();
        assert!(matches!(untold.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied), "{untold}");
    }
}

/// A connection that the packet filter redirected to a listener of this host. The interface
/// of the test stands for a line, and the test for what lies at its other end: a connection
/// the host makes to an address beyond the line comes back over the line as one from a
/// neighbor, which the filter redirects, and the answers go the same way back.
///
/// On macOS the rules go into an anchor of their own and the filter is given back as it
/// was; the test is built there only with `--cfg hostnet_pf`.
#[cfg(any(target_os = "freebsd", target_os = "openbsd", all(target_os = "macos", hostnet_pf)))]
mod redirected {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// Runs the system's tool for the packet filter and returns what it said.
    fn pfctl(arguments: &[&str], input: &str) -> std::process::Output {
        let mut tool = Command::new("pfctl").args(arguments).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("pfctl");
        tool.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        tool.wait_with_output().unwrap()
    }

    /// As `pfctl`, for what has to succeed.
    fn must(arguments: &[&str], input: &str) -> String {
        let done = pfctl(arguments, input);
        let said = format!("{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
        assert!(done.status.success(), "pfctl {arguments:?}: {said}");
        said
    }

    /// The rules of the test in the packet filter, taken out again when dropped.
    struct Rules {
        /// What macOS hands whoever turns the filter on, to turn it off with.
        #[cfg(target_os = "macos")]
        token: String,
    }

    /// The anchor of macOS the rules go into: one that the system's own rules call.
    #[cfg(target_os = "macos")]
    const ANCHOR: &str = "com.apple/hostnet-test";

    impl Rules {
        #[cfg(target_os = "freebsd")]
        fn load(rules: &str) -> Rules {
            // The filter is a module of the kernel, which may be there already.
            if !Command::new("kldstat").args(["-q", "-m", "pf"]).status().unwrap().success() {
                assert!(Command::new("kldload").arg("pf").status().unwrap().success());
            }
            let enabled = pfctl(&["-e"], "");
            assert!(enabled.status.success() || String::from_utf8_lossy(&enabled.stderr).contains("already enabled"), "{enabled:?}");
            must(&["-f", "-"], rules);
            Rules {}
        }

        #[cfg(target_os = "openbsd")]
        fn load(rules: &str) -> Rules {
            must(&["-f", "-"], rules);
            Rules {}
        }

        #[cfg(target_os = "macos")]
        fn load(rules: &str) -> Rules {
            let said = must(&["-E"], "");
            let token = said.lines().find_map(|line| line.strip_prefix("Token : ")).unwrap_or_else(|| panic!("no token in {said}")).trim().to_owned();
            // The token is held from here on, so that the filter is given back if a rule
            // is refused.
            let loaded = Rules { token };
            must(&["-a", ANCHOR, "-f", "-"], rules);
            loaded
        }
    }

    impl Drop for Rules {
        fn drop(&mut self) {
            #[cfg(target_os = "freebsd")]
            {
                pfctl(&["-F", "all"], "");
                pfctl(&["-d"], "");
            }
            #[cfg(target_os = "openbsd")]
            pfctl(&["-f", "/etc/pf.conf"], "");
            #[cfg(target_os = "macos")]
            {
                pfctl(&["-a", ANCHOR, "-F", "all"], "");
                pfctl(&["-X", &self.token], "");
            }
        }
    }

    /// The packet with its addresses changed as the line changes them, if it is one of the
    /// connection: one the host sends from `host` to `target` comes back as one from
    /// `neighbor`, and one that goes to `neighbor` comes back as one to `host`.
    fn turned_around(packet: &[u8], host: IpAddr, neighbor: IpAddr, target: IpAddr) -> Option<Vec<u8>> {
        let headers = etherparse::PacketHeaders::from_ip_slice(packet).ok()?;
        let Some(etherparse::TransportHeader::Tcp(mut tcp)) = headers.transport else {
            return None;
        };
        let payload = headers.payload.slice();
        let mut turned = Vec::with_capacity(packet.len());
        match (headers.net?, host, neighbor, target) {
            (etherparse::NetHeaders::Ipv4(mut header, _), IpAddr::V4(host), IpAddr::V4(neighbor), IpAddr::V4(target)) => {
                if header.source == host.octets() && header.destination == target.octets() {
                    header.source = neighbor.octets();
                } else if header.destination == neighbor.octets() {
                    header.destination = host.octets();
                } else {
                    return None;
                }
                tcp.checksum = tcp.calc_checksum_ipv4(&header, payload).ok()?;
                header.write(&mut turned).ok()?;
            }
            (etherparse::NetHeaders::Ipv6(mut header, _), IpAddr::V6(host), IpAddr::V6(neighbor), IpAddr::V6(target)) => {
                if header.source == host.octets() && header.destination == target.octets() {
                    header.source = neighbor.octets();
                } else if header.destination == neighbor.octets() {
                    header.destination = host.octets();
                } else {
                    return None;
                }
                tcp.checksum = tcp.calc_checksum_ipv6(&header, payload).ok()?;
                header.write(&mut turned).ok()?;
            }
            _ => return None,
        }
        tcp.write(&mut turned).ok()?;
        turned.extend_from_slice(payload);
        Some(turned)
    }

    #[test]
    #[ignore = "creates an interface and loads rules into the packet filter"]
    fn a_redirected_connection_tells_where_it_was_going() {
        let (device, mut queues) = Tun::builder().address(net("10.97.52.1/24")).address(net("fd97:52::1/64")).build().expect("an interface: these tests run as root");
        let (mut reader, mut writer) = queues.remove(0).split().unwrap();
        reader.set_timeout(Some(Duration::from_millis(100)));
        let name = device.name().unwrap();
        // The host's address on the line, its neighbor there, and what lies beyond.
        let ways = [("10.97.52.1", "10.97.52.2", "203.0.113.0/24", "203.0.113.9"), ("fd97:52::1", "fd97:52::2", "2001:db8:113::/48", "2001:db8:113::9")];
        let mut listeners = Vec::new();
        let mut rules = String::new();
        for (host, _, beyond, target) in ways {
            routes::add(&Route::new(net(beyond)).link(device.index())).unwrap();
            let listener = TcpListener::bind(if ip(host).is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let family = if ip(host).is_ipv4() { "inet" } else { "inet6" };
            rules.push_str(&if cfg!(target_os = "openbsd") {
                format!("pass in on {name} {family} proto tcp from any to {target} port 8080 rdr-to {host} port {port}\n")
            } else {
                format!("rdr pass on {name} {family} proto tcp from any to {target} port 8080 -> {host} port {port}\n")
            });
            listeners.push(listener);
        }
        let loaded = Rules::load(&rules);

        let done = Arc::new(AtomicBool::new(false));
        let line = std::thread::spawn({
            let done = done.clone();
            move || {
                let mut packet = vec![0u8; 65_536];
                while !done.load(Ordering::SeqCst) {
                    let length = match reader.blocking_recv_packet(&mut packet) {
                        Ok(length) => length,
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                        Err(error) => panic!("{error}"),
                    };
                    let turned = ways.iter().find_map(|(host, neighbor, _, target)| turned_around(&packet[..length], ip(host), ip(neighbor), ip(target)));
                    if let Some(turned) = turned {
                        writer.blocking_send(&[xtun::Packet::new(&turned)]).unwrap();
                    }
                }
            }
        });

        for ((host, neighbor, _, target), listener) in ways.iter().zip(&listeners) {
            let to = SocketAddr::new(ip(target), 8080);
            let domain = if to.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
            let client = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).unwrap();
            client.bind(&SocketAddr::new(ip(host), 0).into()).unwrap();
            client.connect_timeout(&to.into(), Duration::from_secs(5)).unwrap();
            let mut client = TcpStream::from(client);
            let start = Instant::now();
            let (mut server, from) = loop {
                match listener.accept() {
                    Ok(accepted) => break accepted,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < Duration::from_secs(5), "the connection to {to} did not come to the listener");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            assert_eq!(from, SocketAddr::new(ip(neighbor), client.local_addr().unwrap().port()));
            let was_going = socket::original_destination(&server).unwrap_or_else(|error| panic!("{error}; the filter has: {}", must(&["-s", "states", "-v"], "")));
            assert_eq!(was_going, to);

            // The connection carries what is written to it, there and back.
            server.set_nonblocking(false).unwrap();
            for stream in [&client, &server] {
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            }
            client.write_all(b"asked").unwrap();
            let mut read = [0u8; 5];
            server.read_exact(&mut read).unwrap();
            assert_eq!(&read, b"asked");
            server.write_all(b"told!").unwrap();
            client.read_exact(&mut read).unwrap();
            assert_eq!(&read, b"told!");

            // The end that made the connection was redirected by nobody.
            let untold = socket::original_destination(&client).unwrap_err();
            assert_eq!(untold.kind(), io::ErrorKind::NotFound, "{untold}");

            // The connection ends while the line still carries it. OpenBSD 7.9 and 8.0 end
            // the other connections of the host a moment after an interface goes that a
            // redirected connection is still open on.
            client.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(server.read(&mut read).unwrap(), 0);
            drop(server);
            assert_eq!(client.read(&mut read).unwrap(), 0);
        }

        done.store(true, Ordering::SeqCst);
        line.join().unwrap();
        drop(loaded);
    }
}

/// A monitor that is told its default routes tells them, and asks the system for the
/// interfaces at the moment it is asked.
#[test]
fn a_monitor_is_told_its_default_routes() {
    let loopback = links::list().unwrap().into_iter().find(|link| link.kind == Kind::Loopback).unwrap();
    let (mut monitor, reporter) = Monitor::reported();
    assert_eq!((default_of(&monitor, Family::V4), default_of(&monitor, Family::V6)), (None, None));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(monitor.poll_changed(&mut cx).is_pending());

    let mut other = monitor.clone();
    reporter.set(Family::V6, Some(hostnet::DefaultRoute::new(loopback.index).gateway(ip("2001:db8::1"))));
    await_changed(&mut monitor);
    assert_eq!((default_of(&monitor, Family::V4), default_of(&monitor, Family::V6)), (None, Some((loopback.index, Some(ip("2001:db8::1"))))));
    assert_eq!(monitor.link(loopback.index).unwrap().name, loopback.name);
    assert!(monitor.links().iter().any(|link| link.index == loopback.index));
    assert!(monitor.link(987_654).is_none());
    // The same once more is no change, and the clone is told on its own.
    reporter.set(Family::V6, Some(hostnet::DefaultRoute::new(loopback.index).gateway(ip("2001:db8::1"))));
    assert!(monitor.poll_changed(&mut cx).is_pending());
    await_changed(&mut other);
    reporter.set(Family::V6, None);
    await_changed(&mut monitor);
    assert_eq!(default_of(&monitor, Family::V6), None);
}

/// The resolvers of an iOS program are what the program reports, from its first report on.
#[test]
#[cfg(target_os = "ios")]
fn the_resolvers_are_what_the_program_reports() {
    assert_eq!(resolvers::list().unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert_eq!(resolvers::watch().map(drop).unwrap_err().kind(), io::ErrorKind::Unsupported);
    reported_resolvers_are_listed_and_watched();
}

/// Reports resolvers twice, and checks that the lists and a watcher follow.
#[cfg(any(target_os = "ios", target_os = "android"))]
fn reported_resolvers_are_listed_and_watched() {
    use resolvers::Resolvers;

    let loopback = links::list().unwrap().into_iter().find(|link| link.kind == Kind::Loopback).unwrap().index;
    let of_host = Resolvers::new(None, &[ip("192.0.2.53"), ip("2001:db8::53")]).search(&["one.example"]);
    let of_link = Resolvers::new(Some(loopback), &[ip("192.0.2.54")]);
    resolvers::report(vec![of_link.clone(), of_host.clone()]);
    assert_eq!(resolvers::list().unwrap(), [of_host.clone(), of_link.clone()]);

    let mut watcher = resolvers::watch().unwrap();
    assert_eq!(watcher.snapshot(), [of_host.clone(), of_link.clone()]);
    assert!(watcher.try_next().unwrap().is_none());
    let other = Resolvers::new(None, &[ip("192.0.2.55")]);
    resolvers::report(vec![other.clone()]);
    assert_eq!(resolvers::list().unwrap(), std::slice::from_ref(&other));
    let mut changes = vec![watcher.try_next().unwrap().unwrap(), watcher.try_next().unwrap().unwrap()];
    assert!(watcher.try_next().unwrap().is_none());
    changes.sort_by_key(|change| matches!(change, Change::Removed(_)));
    assert_eq!(changes, [Change::Changed { old: of_host, new: other.clone() }, Change::Removed(of_link)]);
    // The same report once more changes nothing.
    resolvers::report(vec![other]);
    assert!(watcher.try_next().unwrap().is_none());
}

/// What Android lets an application do, and what it leaves to the application to learn from
/// the system's frameworks. The tests run in the place of an application: as the user and
/// under the rules of one. They are run on their own, by `scripts/android.ts`.
#[cfg(target_os = "android")]
mod application {
    use super::*;

    /// The rules Android puts an application under that was built for the system of today.
    const DOMAIN: &[u8] = b"u:r:untrusted_app:s0:c512,c768";
    /// The group of the applications that may use the network.
    const INET: libc::gid_t = 3003;

    /// Runs before anything else of the program, while it has one thread.
    #[used]
    #[unsafe(link_section = ".init_array")]
    static ENTER: extern "C" fn() = enter;

    /// Puts the program into the place of an application, if the variable `HOSTNET_APPLICATION`
    /// names the user to become: the program gives up being root, and takes on the rules of
    /// an application, which a program that runs under those rules cannot be started as from
    /// a file of the shell's. The system lets a root shell of a development build do both.
    extern "C" fn enter() {
        // SAFETY: the calls read the environment and change who the process is, before any
        // other thread of it runs; the texts end with a NUL and the buffers hold what they
        // are said to hold.
        unsafe {
            let named = libc::getenv(c"HOSTNET_APPLICATION".as_ptr());
            if named.is_null() {
                return;
            }
            let user = libc::atoi(named) as libc::uid_t;
            // Opened while the file is still the process's own to write.
            let rules = libc::open(c"/proc/self/attr/current".as_ptr(), libc::O_WRONLY);
            let entered = rules >= 0
                && user >= 10_000
                && libc::setgroups(1, &INET) == 0
                && libc::setresgid(user, user, user) == 0
                && libc::setresuid(user, user, user) == 0
                && libc::write(rules, DOMAIN.as_ptr().cast(), DOMAIN.len()) == DOMAIN.len() as isize;
            if !entered {
                let said = b"the test program could not take the place of an application\n";
                libc::write(2, said.as_ptr().cast(), said.len());
                libc::_exit(70);
            }
            libc::close(rules);
        }
    }

    /// The API level of the Android the tests run on.
    fn api_level() -> u32 {
        let mut value = [0 as libc::c_char; libc::PROP_VALUE_MAX as usize];
        // SAFETY: the name ends with a NUL, and the value has the room the call may fill.
        assert!(unsafe { libc::__system_property_get(c"ro.build.version.sdk".as_ptr(), value.as_mut_ptr()) } > 0);
        // SAFETY: the call ends the value with a NUL.
        unsafe { std::ffi::CStr::from_ptr(value.as_ptr()) }.to_str().unwrap().parse().unwrap()
    }

    /// Fails unless the test runs in the place of an application.
    fn in_place() {
        let rules = std::fs::read("/proc/self/attr/current").unwrap();
        assert!(rules.starts_with(DOMAIN), "the test runs under {:?}", String::from_utf8_lossy(&rules));
        // SAFETY: the call takes nothing and cannot fail.
        assert!(unsafe { libc::geteuid() } >= 10_000);
    }

    fn refused<T>(asked: io::Result<T>, what: &str) {
        match asked {
            Ok(_) => panic!("{what} was not refused"),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{what}: {error}"),
        }
    }

    /// An application of Android 11 and later may ask for the addresses of the host and not
    /// for its interfaces: the interfaces that have an address are listed, by what an
    /// application may ask of each.
    #[test]
    #[ignore = "runs in the place of an application"]
    fn application_lists_the_interfaces_that_have_addresses() {
        in_place();
        let all = links::list().unwrap();
        assert!(all.windows(2).all(|pair| pair[0].index < pair[1].index), "{all:#?}");
        let loopback = all.iter().find(|link| link.kind == Kind::Loopback).expect("a loopback interface");
        assert_eq!(loopback.name, "lo");
        assert!(loopback.up && loopback.running && loopback.mtu > 0, "{loopback:?}");
        assert!(has(loopback, "127.0.0.1/8") && has(loopback, "::1/128"), "{loopback:?}");
        assert_eq!(links::get(loopback.index).unwrap(), *loopback);
        assert_eq!(links::named("lo").unwrap(), *loopback);

        // The interface the host reaches the network through, which an application may ask
        // the routes for.
        let by = routes::lookup(ip("203.0.113.77")).unwrap();
        let uplink = links::get(by.link.expect("an interface to leave through")).unwrap();
        assert!(all.contains(&uplink), "{uplink:?} is none of {all:#?}");
        assert!(uplink.up && uplink.running && !uplink.name.is_empty() && uplink.mtu >= 1280, "{uplink:?}");
        assert!(uplink.kind != Kind::Loopback && uplink.addresses.iter().any(|address| address.net.addr().is_ipv4()), "{uplink:?}");
        // The hardware address of an interface is told to no application. Android before 11
        // tells an application every interface, as it tells root.
        if api_level() >= 30 {
            assert!(all.iter().all(|link| link.hardware_address.is_empty() && !link.addresses.is_empty()), "{all:#?}");
        } else {
            assert!(!uplink.hardware_address.is_empty(), "{uplink:?}");
        }
        assert_eq!(links::get(987_654).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    /// The routes and the rules may be read, nothing may be watched from Android 11 on, and
    /// nothing changed.
    #[test]
    #[ignore = "runs in the place of an application"]
    fn application_reads_what_it_may_not_watch() {
        in_place();
        let listed = routes::list().unwrap();
        assert!(listed.iter().any(|route| route.is_default()), "{listed:#?}");
        assert!(!hostnet::rules::list().unwrap().is_empty());
        // Android before 11 lets an application hear what the kernel tells of the network.
        if api_level() >= 30 {
            refused(links::watch(), "watching the interfaces");
            refused(routes::watch(), "watching the routes");
            refused(hostnet::rules::watch(), "watching the rules");
            refused(Monitor::builder().build(), "following the default route");
        } else {
            links::watch().unwrap();
            routes::watch().unwrap();
            hostnet::rules::watch().unwrap();
            Monitor::builder().build().unwrap();
        }
        let loopback = links::named("lo").unwrap().index;
        refused(links::set_mtu(loopback, 1400), "changing an interface");
        refused(routes::add(&Route::new(net("192.0.2.0/25")).link(loopback)), "adding a route");
    }

    /// The system tells an application nothing of the sockets of the host; what the
    /// application gives in its place is asked.
    #[test]
    #[ignore = "runs in the place of an application"]
    fn application_asks_its_own_finder_for_the_owner_of_a_socket() {
        in_place();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        refused(hostnet::owner(Protocol::Tcp, local, remote), "asking for the owner of a socket");
        // SAFETY: the call takes nothing and cannot fail.
        let user = unsafe { libc::geteuid() };
        hostnet::set_owner_finder(Some(move |protocol, from: SocketAddr, to: SocketAddr| {
            let mut owner = hostnet::Owner::unknown();
            owner.uid = Some(user);
            Ok((protocol == Protocol::Tcp && from == local && to == remote).then_some(owner))
        }));
        assert_eq!(hostnet::owner(Protocol::Tcp, local, remote).unwrap().and_then(|owner| owner.uid), Some(user));
        assert_eq!(hostnet::owner(Protocol::Udp, local, remote).unwrap(), None);
        hostnet::set_owner_finder(None::<fn(Protocol, SocketAddr, SocketAddr) -> io::Result<Option<hostnet::Owner>>>);
        refused(hostnet::owner(Protocol::Tcp, local, remote), "asking for the owner of a socket");
    }

    /// The default route is what the application reports, and a socket is bound to the
    /// interface it names.
    #[test]
    #[ignore = "runs in the place of an application"]
    fn application_tells_the_default_route_it_was_told() {
        in_place();
        let by = routes::lookup(ip("203.0.113.77")).unwrap();
        let (mut monitor, reporter) = Monitor::reported();
        let told = hostnet::DefaultRoute::new(by.link.unwrap());
        let told = by.gateway.map_or(told.clone(), |gateway| told.gateway(gateway));
        reporter.set(Family::V4, Some(told.clone()));
        monitor.blocking_changed().unwrap();
        assert_eq!(monitor.default_route(Family::V4), Some(told.clone()));
        let uplink = monitor.link(told.link).expect("the interface of the default route");
        assert!(monitor.links().contains(&uplink));
        // A socket is bound once: the kernel lets only root bind a socket that is bound
        // anew, or free it. Linux before 5.7 lets only root bind a socket at all.
        for socket in [UdpSocket::bind("0.0.0.0:0").unwrap(), unbound("203.0.113.77:9".parse().unwrap())] {
            assert_eq!(socket::bound_link(&socket).unwrap(), 0);
            if kernel() < (5, 7) {
                refused(socket::bind_link(&socket, uplink.index), "binding a socket");
                continue;
            }
            socket::bind_link(&socket, uplink.index).unwrap();
            assert_eq!(socket::bound_link(&socket).unwrap(), uplink.index);
            refused(socket::bind_link(&socket, 0), "freeing a socket that is bound");
        }
    }

    /// The resolvers are what the application reports.
    #[test]
    #[ignore = "runs in the place of an application"]
    fn application_reports_its_resolvers() {
        in_place();
        assert_eq!(resolvers::list().unwrap(), []);
        reported_resolvers_are_listed_and_watched();
    }
}
