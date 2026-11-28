//! Sending the traffic of the host into one interface.

use std::io;
use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ops::RangeInclusive;
use std::path::PathBuf;
#[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
use std::sync::OnceLock;

use ipnet::IpNet;

use crate::socket::Handle;
use crate::sys;
#[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
use crate::{Family, Monitor};

/// Sends what the host sends to chosen destinations into one interface, and keeps doing so
/// until it is dropped.
///
/// The traffic that is sent there is what goes to a prefix of `include` and to none of
/// `exclude`; [`crate::cover`] says which prefixes that makes. Everything else goes the way
/// it went. So do the packets of a socket that was bound to another interface with
/// [`crate::socket::bind_link`], and on Linux those of a socket that carries the mark the
/// builder was given: this is how the program that reads the interface reaches the network
/// itself.
///
/// A family of addresses is carried only while the interface has an address of that family
/// to send from.
///
/// ```no_run
/// # fn example(tun: u32) -> std::io::Result<()> {
/// let divert = hostnet::Divert::builder(tun)
///     .include(&["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()])
///     .exclude(&["192.0.2.0/24".parse().unwrap()])
///     .install()?;
/// // ... the interface carries the traffic ...
/// divert.remove()
/// # }
/// ```
pub struct Divert {
    installed: Option<sys::divert::Installed>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    mark: Option<u32>,
    #[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    link: u32,
    /// Follows where packets leave the host without the interface, once a socket asks.
    #[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    monitor: OnceLock<Monitor>,
}

/// Keeps a socket on the way it had before the interface took the traffic, for as long as
/// the socket needs it: to be dropped when the socket is closed.
#[must_use = "the socket keeps its way only as long as this is kept"]
pub struct Exemption {
    /// What the system keeps for the socket, where it keeps something.
    _kept: Option<Box<dyn Send + Sync>>,
}

impl std::fmt::Debug for Exemption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exemption").finish_non_exhaustive()
    }
}

/// What a [`Divert`] is installed with.
#[derive(Debug, Clone)]
pub struct Builder {
    pub(crate) link: u32,
    pub(crate) include: Vec<IpNet>,
    pub(crate) exclude: Vec<IpNet>,
    pub(crate) strict: bool,
    pub(crate) state: Option<PathBuf>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) linux: Linux,
    /// The routing table that leads around the interface.
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    pub(crate) bypass_table: u32,
}

/// What only Linux and Android have.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Clone)]
pub(crate) struct Linux {
    pub table: u32,
    pub priority: u32,
    pub mark: Option<(u32, u32)>,
    pub include_users: Vec<RangeInclusive<u32>>,
    pub exclude_users: Vec<RangeInclusive<u32>>,
    pub include_inputs: Vec<String>,
    pub exclude_inputs: Vec<String>,
    pub local_routes: bool,
    pub past_local_routes: Vec<u16>,
    /// The port of the listener that TCP connections are handed to, and the name of the
    /// table of nftables that does it.
    pub redirect: Option<(u16, String)>,
}

impl Divert {
    /// What sends traffic into the interface with this index is installed with.
    pub fn builder(link: u32) -> Builder {
        Builder {
            link,
            include: Vec::new(),
            exclude: Vec::new(),
            strict: false,
            state: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            linux: Linux {
                table: 2023,
                priority: 9000,
                mark: None,
                include_users: Vec::new(),
                exclude_users: Vec::new(),
                include_inputs: Vec::new(),
                exclude_inputs: Vec::new(),
                local_routes: cfg!(target_os = "linux"),
                past_local_routes: Vec::new(),
                redirect: None,
            },
            #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
            bypass_table: 1,
        }
    }

    /// Takes away everything that was installed. Dropping does the same and has nobody to
    /// tell if it fails.
    pub fn remove(mut self) -> io::Result<()> {
        self.installed.take().map_or(Ok(()), sys::divert::Installed::remove)
    }

    /// Has a socket of this program reach `destination` the way it would without the
    /// interface, in whatever way the system has for it. To be called before the socket
    /// connects or sends; what it returns is kept until the socket is closed.
    ///
    /// - Linux and Android: the socket gets the mark the builder was given.
    /// - Without a mark, and on macOS, iOS, illumos and Windows: the socket is bound to the
    ///   interface the destination is reached through as the routes are, or, where that is
    ///   the interface itself, to the one the host's default route for the destination's
    ///   family leaves through.
    /// - FreeBSD and OpenBSD: the socket uses the routing table that leads around the
    ///   interface, which the installation keeps. OpenBSD lets a socket choose its table only
    ///   before it is bound to an address.
    /// - NetBSD: the destination gets a route of its own through the router that led to it
    ///   before, until the last socket that needs it is closed.
    pub fn exempt(&self, socket: &impl Handle, destination: IpAddr) -> io::Result<Exemption> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(mark) = self.mark {
            crate::socket::set_mark(socket, mark)?;
            return Ok(Exemption { _kept: None });
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        {
            let installed = self.installed.as_ref().expect("installed until it is removed");
            Ok(Exemption { _kept: installed.exempt(socket, destination)? })
        }
        #[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
        {
            // A destination that another route reaches before the interface, as one on a
            // network the host is on, stays on that route's interface.
            let direct = crate::routes::lookup(destination).ok().and_then(|route| route.link).filter(|link| *link != self.link);
            let link = match direct {
                Some(link) => link,
                None => {
                    let monitor = match self.monitor.get() {
                        Some(monitor) => monitor,
                        None => {
                            let monitor = Monitor::builder().exclude(self.link).build()?;
                            self.monitor.get_or_init(|| monitor)
                        }
                    };
                    let family = Family::of(&destination);
                    let route = monitor.default_route(family).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NetworkUnreachable, format!("the host has no default route for {family:?} besides the interface"))
                    })?;
                    route.link
                }
            };
            crate::socket::bind_link(socket, link)?;
            Ok(Exemption { _kept: None })
        }
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        if let Some(installed) = self.installed.take() {
            let _ = installed.remove();
        }
    }
}

impl Builder {
    /// The destinations whose traffic goes into the interface.
    pub fn include(mut self, nets: &[IpNet]) -> Builder {
        self.include.extend_from_slice(nets);
        self
    }

    /// Destinations among those included whose traffic stays as it is.
    pub fn exclude(mut self, nets: &[IpNet]) -> Builder {
        self.exclude.extend_from_slice(nets);
        self
    }

    /// Whether traffic that should go into the interface and cannot is refused rather than
    /// sent another way: the traffic of a family that the interface has no address of, when
    /// no prefix of that family was included.
    pub fn strict(mut self, strict: bool) -> Builder {
        self.strict = strict;
        self
    }

    /// A file that keeps what was installed. A program that ends without removing what it
    /// installed leaves it behind; the next installation with the same file removes that
    /// first. Without a file, the next installation finds only what an installation with the
    /// same numbers left.
    pub fn state(mut self, path: impl Into<PathBuf>) -> Builder {
        self.state = Some(path.into());
        self
    }

    /// The mark of the sockets whose packets stay as they are: a packet whose mark is `value`
    /// under `mask`.
    ///
    /// Android reads the network of a packet out of its mark: the bits 21 to 28 are the ones
    /// it leaves free, and a packet with any of the lower 16 set finds no route.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn mark(mut self, value: u32, mask: u32) -> Builder {
        self.linux.mark = Some((value, mask));
        self
    }

    /// The routing table that holds the routes into the interface; 2023 unless told.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn table(mut self, table: u32) -> Builder {
        self.linux.table = table;
        self
    }

    /// The first of the ten priorities the policy rules take; 9000 unless told. Rules of
    /// the host that come before them are tried first.
    ///
    /// The rules of Android itself take the priorities from 10000, and send the connections
    /// of an application to its network; only rules before them carry those.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn priority(mut self, priority: u32) -> Builder {
        self.linux.priority = priority;
        self
    }

    /// Only the traffic of these users goes into the interface.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn include_users(mut self, users: &[RangeInclusive<u32>]) -> Builder {
        self.linux.include_users.extend_from_slice(users);
        self
    }

    /// The traffic of these users stays as it is.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn exclude_users(mut self, users: &[RangeInclusive<u32>]) -> Builder {
        self.linux.exclude_users.extend_from_slice(users);
        self
    }

    /// Of the traffic the host forwards, only what arrives on these interfaces goes into the
    /// interface. Unless told, all of it does.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn include_inputs(mut self, names: &[&str]) -> Builder {
        self.linux.include_inputs.extend(names.iter().map(|name| (*name).to_owned()));
        self
    }

    /// The traffic the host forwards from these interfaces stays as it is.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn exclude_inputs(mut self, names: &[&str]) -> Builder {
        self.linux.exclude_inputs.extend(names.iter().map(|name| (*name).to_owned()));
        self
    }

    /// Whether the routes of the main table that are more specific than a default route stay
    /// ahead of the interface, so that the networks the host is on directly are reached as
    /// before. On by default on Linux; off on Android, whose main table has no such part.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn local_routes(mut self, keep: bool) -> Builder {
        self.linux.local_routes = keep;
        self
    }

    /// Destination ports whose packets go into the interface even where a route of the main
    /// table would keep them out of it: with 53, the questions a host asks a resolver on
    /// its own network.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn past_local_routes(mut self, ports: &[u16]) -> Builder {
        self.linux.past_local_routes.extend_from_slice(ports);
        self
    }

    /// Hands the TCP connections that would go into the interface to a listener on this port
    /// of the host instead, by a table of nftables with this name. The host's own TCP then
    /// carries each of them, and the listener learns where a connection was going with
    /// [`crate::socket::original_destination`]. The interface carries the rest.
    ///
    /// A kernel without nftables, as Android's are, does it by rules in the `nat` tables of
    /// iptables, for the connections of the host itself and in the families it has such a
    /// table for; the connections it leaves out arrive in the interface.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn redirect(mut self, port: u16, table: &str) -> Builder {
        self.linux.redirect = Some((port, table.to_owned()));
        self
    }

    /// The routing table that leads around the interface, for the sockets that
    /// [`Divert::exempt`] sets apart; 1 unless told. The installation makes the table if the
    /// system has none of that number, keeps in it the routes of the main table but those
    /// into the interface, and marks the routes it puts there to find them again; routes
    /// that something else put there stay, and count.
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    pub fn bypass_table(mut self, table: u32) -> Builder {
        self.bypass_table = table;
        self
    }

    /// Installs everything, after removing what an earlier installation left behind.
    ///
    /// Linux before 4.17 keeps no origin of a rule, by which an installation finds its own
    /// rules again: there, it fails with [`io::ErrorKind::Unsupported`].
    pub fn install(self) -> io::Result<Divert> {
        #[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
        let link = self.link;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mark = self.linux.mark.map(|(value, _)| value);
        Ok(Divert {
            installed: Some(sys::divert::Installed::install(self)?),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            mark,
            #[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
            link,
            #[cfg(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
            monitor: OnceLock::new(),
        })
    }
}
