# hostnet

The network settings of a host for Rust: interfaces, routes, policy rules and resolvers, read, changed and followed as they change, the default route, the process behind a connection, and the traffic of the host sent into one interface, on Linux, Android, macOS, iOS, FreeBSD, NetBSD, OpenBSD, illumos and Windows.

![Where it sits](assets/overview.svg)

## What changed

Everything the library lists it can watch. A `Watcher` holds the set as the system has it and tells how it differs from what its reader saw last: an interface that arrived, a route whose gateway changed, a rule that is gone.

```rust
async fn example() -> std::io::Result<()> {
    let mut links = hostnet::links::watch()?;
    println!("{:?}", links.snapshot());
    loop {
        match links.next().await? {
            hostnet::Change::Added(link) => println!("{} arrived", link.name),
            hostnet::Change::Changed { old, new } => println!("{}: {:?} is now {:?}", new.name, old.addresses, new.addresses),
            hostnet::Change::Removed(link) => println!("{} left", link.name),
        }
    }
}
```

A change that was undone before it was read is no change, several changes of one thing come as one, and a reader that falls behind never has more to catch up with than the set holds. When the system drops events because its own queue ran over, the library lists the set again and the reader still gets exactly what differs.

Every wait comes as an `async` method, a `poll_` method, a `try_` method that never waits and a `blocking_` method. None of them needs a runtime: one thread of the library waits on the system for every watcher of the process, and wakes whatever task waits.

`Monitor` follows the default route of each family, and leaves out the interfaces it is told to:

```rust
async fn example(tun: u32) -> std::io::Result<()> {
    let mut monitor = hostnet::Monitor::builder().exclude(tun).build()?;
    loop {
        // Through which interface, and which router, the host reaches the network.
        println!("{:?}", monitor.default_route(hostnet::Family::V4));
        monitor.changed().await?;
    }
}
```

Where a system tells a program nothing of its routes, as Android and iOS tell an application nothing, `Monitor::reported` makes a monitor that follows what the program reports to it, from the system's own frameworks.

## Traffic into one interface

![Traffic into one interface](assets/divert.svg)

`Divert` sends what the host sends to chosen destinations into one interface, such as a TUN interface that a program reads, and takes everything away again when it is dropped. The destinations are prefixes to include and prefixes to exclude; `hostnet::cover` says which prefixes that leaves.

```rust
fn example(tun: u32, socket: &std::net::UdpSocket) -> std::io::Result<()> {
    let divert = hostnet::Divert::builder(tun)
        .include(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
        .exclude(&["192.0.2.0/24".parse().unwrap()])
        .state("/var/run/example.state")
        .install()?;
    // A socket of the program itself leaves the way it left before.
    let _kept = divert.exempt(socket, "203.0.113.7".parse().unwrap())?;
    divert.remove()
}
```

Each system does it with what it has:

| System | Into the interface | A socket set apart |
| --- | --- | --- |
| Linux, Android | a routing table of its own and policy rules that lead to it; TCP connections handed to a listener of the host by nftables, or by iptables where a kernel has no nftables | carries a mark, or is bound to an interface |
| macOS, iOS, illumos | a route for each prefix | is bound to an interface |
| FreeBSD, OpenBSD | a route for each prefix | uses a routing table that is kept as the main one is, without those routes |
| NetBSD | a route for each prefix | has a route for its destination, through the router that led there before |
| Windows | a route for each prefix; with `strict`, filters that refuse what would leave another way | is bound to an interface |

What an installation put into the system it keeps there: a rule that another program removed comes back, and the rules follow the addresses of the interface. With a state file, the next installation first removes what a program that ended early left behind.

## Sockets, and whose they are

`hostnet::socket` sets what decides the way and the behaviour of a socket of any kind, from the standard library, a runtime or `socket2`: the interface it is bound to, its mark, its routing table, the probes of an idle connection, data in the first packet of a connection, several paths at once, the class of service of its packets, and where a redirected connection or datagram was going.

`hostnet::owner` finds the process behind a connection or a datagram by its two ends:

```rust
fn example(local: std::net::SocketAddr, remote: std::net::SocketAddr) -> std::io::Result<()> {
    if let Some(owner) = hostnet::owner(hostnet::Protocol::Tcp, local, remote)? {
        println!("{:?} runs {:?}", owner.pid, owner.path);
    }
    Ok(())
}
```

`hostnet::resolvers` lists and watches the resolvers the host asks for names, each set with the domains whose names it is asked, sets those of an interface or of the host for as long as an `Override` is kept, and, with the `dhcp` feature, asks the DHCP server of a network which resolvers it hands out.

## Systems

![One interface, nine systems](assets/systems.svg)

| System | Interfaces and routes | Owner of a socket | Resolvers |
| --- | --- | --- | --- |
| Linux | rtnetlink, with policy rules | an exact question to `sock_diag`, then `/proc` | `resolv.conf`; systemd-resolved for each interface |
| Android | as Linux, for a program that is root; its rules come before the system's own | as Linux; an application gives what asks the system's frameworks | |
| macOS | routing socket and `sysctl`; a table for each interface that has routes of its own | the system's list of connections | the system's configuration store |
| iOS | routing socket and `sysctl`, to read | an application gives what asks the system's frameworks | |
| FreeBSD | routing socket and `sysctl`, every FIB | the lists of connections and of open files | `resolv.conf` |
| NetBSD | routing socket and `sysctl` | the lists of connections and of open files | `resolv.conf` |
| OpenBSD | routing socket and `sysctl`, every routing table | the list of open files | `resolv.conf`; a proposal for each interface |
| illumos | the tables of the IP driver, and the routing socket | the tables of connections, then `/proc` | `resolv.conf` |
| Windows | IP Helper | the tables of connections | each interface's settings and the name resolution policy |

What a system does not have is not there: `rules` exists on Linux and Android alone, and a function that a system has no way to carry out says `Unsupported`.

The `futures` feature makes a `Watcher` a `Stream`; `dhcp` adds `resolvers::dhcp`; `resolved` reads and sets the resolvers of each interface through systemd-resolved.

## Architecture

![Architecture](assets/architecture.svg)

## Performance

![Finding the process behind a connection](assets/owner.svg)

`bench/` holds one program that asks hostnet, [netstat2](https://crates.io/crates/netstat2) and [netsock](https://crates.io/crates/netsock) the same question: which process has this connection, one of a number the program holds open. The median time of a lookup, in milliseconds:

| | Connections | hostnet | netsock | netstat2 |
| --- | --- | --- | --- | --- |
| Linux | 100 | 0.15 | 0.45 | 0.45 |
| Linux | 1000 | 1.31 | 2.40 | 2.74 |
| Linux | 3000 | 3.97 | 9.98 | 9.49 |
| macOS | 100 | 0.72 | 5.15 | 5.29 |
| macOS | 1000 | 3.20 | 7.37 | 7.73 |
| macOS | 3000 | 14.26 | 12.75 | 12.12 |

On Linux the library asks the kernel about the one socket and then reads which files the processes of the socket's user have open. On macOS it reads the system's list of every socket, which grows with the host: at a few thousand connections the lists of each process, which the other two read, come out ahead.

## Tests

```bash
cargo test --all-features
```

The tests that change settings make real interfaces with [xtun](https://crates.io/crates/xtun), and routes, rules and filters of their own, and send only to addresses that are kept for documents. Each system has a script that takes them to a machine of that system and runs them there as root: `node scripts/linux.ts` in a container, `scripts/android.ts` on an emulator, `scripts/apple.ts` on this Mac and in the iOS Simulator, with `scripts/apple-pf.sh` for the one test that turns the Mac's packet filter on, `scripts/vm.ts freebsd`, `netbsd`, `openbsd` and `illumos` in virtual machines, and `scripts/windows.ts <user@address>` over SSH. The machines are those of xtun's scripts, which lie next to this repository. The fuzz targets, for everything that reads bytes a system or a file hands over, are in `fuzz/`.
