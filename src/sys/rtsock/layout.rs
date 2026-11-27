//! How each system lays out the messages of its routing socket. The systems share the
//! messages and differ in where the fields are; a layout says where, as data, so that the
//! messages of every system can be read and written on any of them.

/// A field of a header: where it begins and how many bytes it has.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Field {
    pub at: usize,
    pub width: usize,
}

const fn field(at: usize, width: usize) -> Field {
    Field { at, width }
}

/// Where the socket addresses of a message begin.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Start {
    /// Behind a header of this size.
    After(usize),
    /// Where a field of the header, two bytes at this place, says.
    At(usize),
}

/// How long a socket address in a message is.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Lengths {
    /// As its first byte says, rounded up to this many bytes; an address of length zero takes
    /// that many.
    Counted(usize),
    /// As its family says: the system's socket addresses have no length in them.
    ByFamily,
}

/// The header of a message about a route.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RouteHeader {
    /// The size of the header, which a message that is written has in front.
    pub size: usize,
    pub start: Start,
    pub index: usize,
    /// The routing table, where a message names one.
    pub table: Option<usize>,
    /// The priority among routes to the same destinations, where a route has one.
    pub priority: Option<usize>,
    pub flags: usize,
    pub addrs: usize,
    pub pid: usize,
    pub seq: usize,
    pub errno: usize,
    /// Which of the route's measures a message sets.
    pub inits: Field,
    /// Which of them are not to change.
    pub locks: Field,
    pub mtu: Field,
}

/// The header of a message about an interface.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LinkHeader {
    pub start: Start,
    pub addrs: usize,
    pub flags: usize,
    pub index: usize,
    /// Where the interface's data begin: at a fixed place, or where a field says.
    pub data: Start,
    /// The largest packet, from the beginning of the data.
    pub mtu: Field,
    /// The state of the link, from the beginning of the data, where the data have it.
    pub link_state: Option<Field>,
    /// The least value of that field that says the link is up; zero says the state is not
    /// known.
    pub link_up: u64,
}

/// The header of a message about an address of an interface.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AddressHeader {
    pub start: Start,
    pub addrs: usize,
    pub index: usize,
}

/// The message that tells of an interface that arrived or left.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Announce {
    pub kind: u8,
    pub index: usize,
    pub what: usize,
}

/// The flags of a route that the systems number differently, or do not all have.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Flags {
    /// Entries the system makes for one neighbor or one destination while it uses a route:
    /// they are no routes of its table.
    pub made_in_use: i32,
    pub local: i32,
    pub broadcast: i32,
    pub multicast: i32,
    /// The route is for packets bound to its interface alone.
    pub scoped: i32,
    /// The route's largest packet was set by hand.
    pub fixed_mtu: i32,
}

/// The layout of one system.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    pub version: u8,
    pub lengths: Lengths,
    pub inet6: u8,
    pub link_family: u8,
    /// The size of the socket address that names an interface.
    pub link_address: usize,
    /// Link-local IPv6 addresses carry the index of their interface in their third and
    /// fourth bytes when the system writes them, and are to be written so.
    pub embedded_scope: bool,
    /// A route to the destinations on a link names the interface by an address of the
    /// interface in the router's place; the other systems take the interface's index there.
    pub link_by_address: bool,
    /// Such a route names the interface by its index too, in the place a route through a
    /// router has for it.
    pub link_besides_address: bool,
    pub route: RouteHeader,
    pub new_address: u8,
    pub deleted_address: u8,
    /// Another change of an address, where the system has a message for it.
    pub changed_address: Option<u8>,
    pub address: AddressHeader,
    pub info: u8,
    pub link: LinkHeader,
    /// The message about an interface that only a listing has, and its header.
    pub listed_info: Option<(u8, LinkHeader)>,
    /// The message about a route that only a listing has; its header is that of the others.
    pub listed_route: Option<u8>,
    pub announce: Option<Announce>,
    /// The message that says messages were lost.
    pub desync: Option<u8>,
    pub flags: Flags,
}

pub(crate) const RTM_ADD: u8 = 1;
pub(crate) const RTM_DELETE: u8 = 2;
pub(crate) const RTM_CHANGE: u8 = 3;
pub(crate) const RTM_GET: u8 = 4;

pub(crate) const RTA_DST: usize = 0;
pub(crate) const RTA_GATEWAY: usize = 1;
pub(crate) const RTA_NETMASK: usize = 2;
pub(crate) const RTA_IFP: usize = 4;
pub(crate) const RTA_IFA: usize = 5;
pub(crate) const RTA_BRD: usize = 7;

pub(crate) const RTF_UP: i32 = 0x1;
pub(crate) const RTF_GATEWAY: i32 = 0x2;
pub(crate) const RTF_HOST: i32 = 0x4;
pub(crate) const RTF_REJECT: i32 = 0x8;
pub(crate) const RTF_DYNAMIC: i32 = 0x10;
pub(crate) const RTF_STATIC: i32 = 0x800;
pub(crate) const RTF_BLACKHOLE: i32 = 0x1000;
/// Two flags these systems leave to whoever adds a route, to find it again.
pub(crate) const RTF_PROTO2: i32 = 0x4000;
pub(crate) const RTF_PROTO1: i32 = 0x8000;

/// The measure of a route that is its largest packet.
pub(crate) const RTV_MTU: u64 = 0x1;

pub(crate) const IFF_UP: i32 = 0x1;
pub(crate) const IFF_BROADCAST: i32 = 0x2;
pub(crate) const IFF_LOOPBACK: i32 = 0x8;
pub(crate) const IFF_POINTOPOINT: i32 = 0x10;
pub(crate) const IFF_RUNNING: i32 = 0x40;
pub(crate) const IFF_MULTICAST: i32 = 0x8000;

/// macOS and iOS.
pub(crate) const DARWIN: Layout = Layout {
    version: 5,
    lengths: Lengths::Counted(4),
    inet6: 30,
    link_family: 18,
    link_address: 20,
    embedded_scope: true,
    link_by_address: false,
    link_besides_address: false,
    route: RouteHeader {
        size: 92,
        start: Start::After(92),
        index: 4,
        table: None,
        priority: None,
        flags: 8,
        addrs: 12,
        pid: 16,
        seq: 20,
        errno: 24,
        inits: field(32, 4),
        locks: field(36, 4),
        mtu: field(40, 4),
    },
    new_address: 0xc,
    deleted_address: 0xd,
    changed_address: None,
    address: AddressHeader { start: Start::After(20), addrs: 4, index: 12 },
    info: 0xe,
    link: LinkHeader { start: Start::After(112), addrs: 4, flags: 8, index: 12, data: Start::After(16), mtu: field(8, 4), link_state: None, link_up: 0 },
    listed_info: Some((
        0x12,
        LinkHeader { start: Start::After(160), addrs: 4, flags: 8, index: 12, data: Start::After(32), mtu: field(8, 4), link_state: None, link_up: 0 },
    )),
    listed_route: Some(0x14),
    announce: None,
    desync: None,
    flags: Flags { made_in_use: 0x400 | 0x20000, local: 0x20_0000, broadcast: 0x40_0000, multicast: 0x80_0000, scoped: 0x100_0000, fixed_mtu: 0 },
};

/// FreeBSD on a machine with 64-bit longs.
pub(crate) const FREEBSD: Layout = Layout {
    version: 5,
    lengths: Lengths::Counted(8),
    inet6: 28,
    link_family: 18,
    link_address: 54,
    embedded_scope: false,
    link_by_address: false,
    link_besides_address: false,
    route: RouteHeader {
        size: 152,
        start: Start::After(152),
        index: 4,
        table: None,
        priority: None,
        flags: 8,
        addrs: 12,
        pid: 16,
        seq: 20,
        errno: 24,
        inits: field(32, 8),
        locks: field(40, 8),
        mtu: field(48, 8),
    },
    new_address: 0xc,
    deleted_address: 0xd,
    changed_address: None,
    address: AddressHeader { start: Start::After(20), addrs: 4, index: 12 },
    info: 0xe,
    link: LinkHeader {
        start: Start::After(168),
        addrs: 4,
        flags: 8,
        index: 12,
        data: Start::After(16),
        mtu: field(8, 4),
        link_state: Some(field(4, 1)),
        link_up: 2,
    },
    listed_info: None,
    listed_route: None,
    announce: Some(Announce { kind: 0x11, index: 4, what: 22 }),
    desync: None,
    flags: Flags { made_in_use: 0x400, local: 0x20_0000, broadcast: 0x40_0000, multicast: 0x80_0000, scoped: 0, fixed_mtu: 0x8_0000 },
};

/// NetBSD, which aligns everything to eight bytes on every machine.
pub(crate) const NETBSD: Layout = Layout {
    version: 4,
    lengths: Lengths::Counted(8),
    inet6: 24,
    link_family: 18,
    link_address: 32,
    embedded_scope: true,
    link_by_address: false,
    link_besides_address: false,
    route: RouteHeader {
        size: 120,
        start: Start::After(120),
        index: 4,
        table: None,
        priority: None,
        flags: 8,
        addrs: 12,
        pid: 16,
        seq: 20,
        errno: 24,
        inits: field(32, 4),
        locks: field(40, 8),
        mtu: field(48, 8),
    },
    new_address: 0x16,
    deleted_address: 0x17,
    changed_address: Some(0x18),
    address: AddressHeader { start: Start::After(32), addrs: 12, index: 4 },
    info: 0x14,
    link: LinkHeader {
        start: Start::After(152),
        addrs: 4,
        flags: 8,
        index: 12,
        data: Start::After(16),
        mtu: field(8, 8),
        link_state: Some(field(4, 4)),
        link_up: 2,
    },
    listed_info: None,
    listed_route: None,
    announce: Some(Announce { kind: 0x10, index: 4, what: 22 }),
    desync: None,
    flags: Flags { made_in_use: 0x400, local: 0x4_0000, broadcast: 0x8_0000, multicast: 0, scoped: 0, fixed_mtu: 0 },
};

/// OpenBSD on a machine with 64-bit longs.
pub(crate) const OPENBSD: Layout = Layout {
    version: 5,
    lengths: Lengths::Counted(8),
    inet6: 24,
    link_family: 18,
    link_address: 32,
    embedded_scope: true,
    link_by_address: true,
    link_besides_address: false,
    route: RouteHeader {
        size: 96,
        start: Start::At(4),
        index: 6,
        table: Some(8),
        priority: Some(10),
        flags: 16,
        addrs: 12,
        pid: 24,
        seq: 28,
        errno: 32,
        inits: field(36, 4),
        locks: field(56, 4),
        mtu: field(60, 4),
    },
    new_address: 0xc,
    deleted_address: 0xd,
    changed_address: Some(0x14),
    address: AddressHeader { start: Start::At(4), addrs: 12, index: 6 },
    info: 0xe,
    link: LinkHeader {
        start: Start::At(4),
        addrs: 12,
        flags: 16,
        index: 6,
        data: Start::After(24),
        mtu: field(4, 4),
        link_state: Some(field(3, 1)),
        link_up: 4,
    },
    listed_info: None,
    listed_route: None,
    announce: Some(Announce { kind: 0xf, index: 6, what: 8 }),
    desync: Some(0x10),
    flags: Flags { made_in_use: 0x400 | 0x1_0000 | 0x2_0000, local: 0x20_0000, broadcast: 0x40_0000, multicast: 0x200, scoped: 0, fixed_mtu: 0 },
};

/// illumos, whose socket addresses have no length in them and lie in a message one right
/// behind the other.
pub(crate) const ILLUMOS: Layout = Layout {
    version: 3,
    lengths: Lengths::ByFamily,
    inet6: 26,
    link_family: 25,
    link_address: 252,
    embedded_scope: false,
    link_by_address: true,
    link_besides_address: true,
    route: RouteHeader {
        size: 76,
        start: Start::After(76),
        index: 4,
        table: None,
        priority: None,
        flags: 8,
        addrs: 12,
        pid: 16,
        seq: 20,
        errno: 24,
        inits: field(32, 4),
        locks: field(36, 4),
        mtu: field(40, 4),
    },
    new_address: 0xc,
    deleted_address: 0xd,
    changed_address: Some(0xf),
    address: AddressHeader { start: Start::After(20), addrs: 4, index: 12 },
    info: 0xe,
    link: LinkHeader { start: Start::After(84), addrs: 4, flags: 8, index: 12, data: Start::After(16), mtu: field(4, 4), link_state: None, link_up: 0 },
    listed_info: None,
    listed_route: None,
    announce: None,
    desync: None,
    flags: Flags { made_in_use: 0, local: 0, broadcast: 0, multicast: 0, scoped: 0, fixed_mtu: 0 },
};

/// The layout of the system the library is built for.
#[cfg(target_os = "illumos")]
pub(crate) const HERE: Layout = ILLUMOS;
/// The layout of the system the library is built for.
#[cfg(target_vendor = "apple")]
pub(crate) const HERE: Layout = DARWIN;
/// The layout of the system the library is built for.
#[cfg(target_os = "freebsd")]
pub(crate) const HERE: Layout = FREEBSD;
/// The layout of the system the library is built for.
#[cfg(target_os = "netbsd")]
pub(crate) const HERE: Layout = NETBSD;
/// The layout of the system the library is built for.
#[cfg(target_os = "openbsd")]
pub(crate) const HERE: Layout = OPENBSD;
