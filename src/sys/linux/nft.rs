//! A table of nftables that hands the TCP connections bound for an interface to a listener
//! of this host instead: the host's own TCP then carries each connection, and whatever reads
//! the interface has only the rest to carry.
//!
//! ```text
//! table inet <name> {
//!     chain output {
//!         type nat hook output priority -150
//!         oifname <interface> meta l4proto tcp redirect to :<port>
//!     }
//!     chain prerouting {
//!         type nat hook prerouting priority -99
//!         meta l4proto tcp fib daddr . iif oifname <interface> redirect to :<port>
//!     }
//! }
//! ```
//!
//! A connection of this host is redirected once its route is chosen and leads into the
//! interface, so everything that decides the route decides this too. A connection the host
//! forwards has no route yet where it is redirected, and is asked about in the same routes.
//! The listener learns where a connection was going from the connection itself.

use std::io;

use netlink_packet_core::{
    DefaultNla, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_netfilter::nftables::{
    ChainAttribute, ChainMessage, Cmp, DataAttribute, Expressions, Hook, Immediate, InetHookNumber, ListAttribute, Meta, MetaKey, NfTablesMessage, Operator,
    Register, RuleAttribute, RuleMessage, TableAttribute, TableFlags, TableMessage,
};
use netlink_packet_netfilter::none::ControlMessage;
use netlink_packet_netfilter::{NetfilterHeader, NetfilterMessage, NetfilterMessageInner, NetfilterProtoFamily};
use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{Socket, SocketAddr};

/// The number of nftables among the parts of netfilter that talk over netlink.
const NFNL_SUBSYS_NFTABLES: u16 = 10;
/// The length of an interface's name with its NUL, which is how nftables compares names.
const NAME: usize = 16;

const TCP: u8 = 6;
/// What a lookup in the routes is to tell: the name of the interface a packet would leave by.
const NFT_FIB_RESULT_OIFNAME: u32 = 2;
/// What the lookup goes by: where the packet goes to, and where it came in.
const NFTA_FIB_F_DADDR: u32 = 1 << 1;
const NFTA_FIB_F_IIF: u32 = 1 << 3;
/// A redirection names a port.
const NF_NAT_RANGE_PROTO_SPECIFIED: u32 = 1 << 1;

/// The table, for as long as it is to be there.
pub(crate) struct Table {
    name: String,
    /// The socket the table was made through, which a kernel that knows of owners removes
    /// the table with.
    socket: Socket,
    sequence: u32,
}

/// A number as nftables takes it in an attribute.
fn number(kind: u16, value: u32) -> DefaultNla {
    DefaultNla::new(kind, value.to_be_bytes().to_vec())
}

/// The expressions that load a property of the packet and go on only if it is `value`.
fn is(key: MetaKey, value: Vec<u8>) -> [ListAttribute<netlink_packet_netfilter::nftables::ExpressionAttribute>; 2] {
    [
        Expressions::Meta(vec![Meta::Key(key), Meta::DestinationRegister(Register::Reg1)]).into(),
        Expressions::Cmp(vec![Cmp::SourceRegister(Register::Reg1), Cmp::Op(Operator::Equal), Cmp::Data(DataAttribute::Value(value))]).into(),
    ]
}

/// The name of an interface as nftables compares it: with zeros up to its full length.
fn padded(name: &str) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.resize(NAME, 0);
    bytes
}

/// The expressions that send a packet to the port of this host.
fn redirect(port: u16) -> [ListAttribute<netlink_packet_netfilter::nftables::ExpressionAttribute>; 2] {
    [
        Expressions::Immediate(vec![Immediate::DestinationRegister(Register::Reg1), Immediate::Data(DataAttribute::Value(port.to_be_bytes().to_vec()))]).into(),
        Expressions::Other { expression_type: "redir".to_owned(), attributes: vec![number(1, u32::from(Register::Reg1)), number(3, NF_NAT_RANGE_PROTO_SPECIFIED)] }.into(),
    ]
}

/// What a kernel without nftables is asked for in vain.
fn absent() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "the kernel has no nftables")
}

/// Whether an error says that the kernel has no nftables.
pub(crate) fn is_absent(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported && error.raw_os_error().is_none()
}

/// A socket to netfilter, which gives up on an answer that does not come.
fn open() -> io::Result<Socket> {
    use std::os::fd::AsRawFd;
    let mut socket = match Socket::new(NETLINK_NETFILTER) {
        // A kernel in which nothing of netfilter talks over netlink.
        Err(error) if error.raw_os_error() == Some(libc::EPROTONOSUPPORT) => return Err(absent()),
        socket => socket?,
    };
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let patience = libc::timeval { tv_sec: 10, tv_usec: 0 };
    // SAFETY: the value is readable for its size.
    let set = unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const patience).cast(), size_of::<libc::timeval>() as libc::socklen_t) };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

impl Table {
    /// Makes the table `name`, in place of one of that name that an earlier run left.
    pub fn install(name: &str, link: &str, port: u16) -> io::Result<Table> {
        let mut table = Table { name: name.to_owned(), socket: open()?, sequence: 0 };
        table.delete()?;
        // A kernel that knows nothing of owners refuses the flag, and the table is removed
        // by its name alone.
        match table.create(link, port, TableFlags::Owner) {
            Err(error) if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) => table.create(link, port, TableFlags::empty())?,
            result => result?,
        }
        Ok(table)
    }

    /// Removes the table `name` that an earlier run left, if it did.
    pub fn clear(name: &str) -> io::Result<()> {
        Table { name: name.to_owned(), socket: open()?, sequence: 0 }.delete()
    }

    pub fn remove(mut self) -> io::Result<()> {
        self.delete()
    }

    fn create(&mut self, link: &str, port: u16, flags: TableFlags) -> io::Result<()> {
        let name = || self.name.clone();
        let chain = |chain: &str, hook: InetHookNumber, priority: i32| {
            NfTablesMessage::NewChain(ChainMessage {
                attributes: vec![
                    ChainAttribute::Table(name()),
                    ChainAttribute::Name(chain.to_owned()),
                    ChainAttribute::Type("nat".to_owned()),
                    ChainAttribute::Hook(vec![Hook::Number(hook.into()), Hook::Priority(priority as u32)]),
                ],
            })
        };
        let rule = |chain: &str, expressions: Vec<ListAttribute<netlink_packet_netfilter::nftables::ExpressionAttribute>>| {
            NfTablesMessage::NewRule(RuleMessage {
                attributes: vec![RuleAttribute::Table(name()), RuleAttribute::Chain(chain.to_owned()), RuleAttribute::Expressions(expressions)],
            })
        };
        let leaves_by_link = is(MetaKey::Oifname, padded(link));
        let would_leave_by_link = [
            Expressions::Other {
                expression_type: "fib".to_owned(),
                attributes: vec![number(1, u32::from(Register::Reg1)), number(2, NFT_FIB_RESULT_OIFNAME), number(3, NFTA_FIB_F_DADDR | NFTA_FIB_F_IIF)],
            }
            .into(),
            Expressions::Cmp(vec![Cmp::SourceRegister(Register::Reg1), Cmp::Op(Operator::Equal), Cmp::Data(DataAttribute::Value(padded(link)))]).into(),
        ];
        let messages = vec![
            (NfTablesMessage::NewTable(TableMessage { attributes: vec![TableAttribute::Name(name()), TableAttribute::Flags(flags)] }), 0),
            (chain("output", InetHookNumber::LocalOut, -150), 0),
            (chain("prerouting", InetHookNumber::PreRouting, -99), 0),
            (rule("output", leaves_by_link.into_iter().chain(is(MetaKey::L4Proto, vec![TCP])).chain(redirect(port)).collect()), NLM_F_APPEND),
            (rule("prerouting", is(MetaKey::L4Proto, vec![TCP]).into_iter().chain(would_leave_by_link).chain(redirect(port)).collect()), NLM_F_APPEND),
        ];
        self.batch(messages)
    }

    fn delete(&mut self) -> io::Result<()> {
        let message = NfTablesMessage::DeleteTable(TableMessage { attributes: vec![TableAttribute::Name(self.name.clone())] });
        match self.batch(vec![(message, 0)]) {
            // No table of that name.
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            result => result,
        }
    }

    /// Sends the messages as one batch, of which the kernel does all or nothing, and waits
    /// until it has answered each.
    fn batch(&mut self, messages: Vec<(NfTablesMessage, u16)>) -> io::Result<()> {
        let mut bytes = Vec::new();
        let mut push = |sequence: u32, flags: u16, header: NetfilterHeader, inner: NetfilterMessageInner| {
            let mut netlink = NetlinkHeader::default();
            netlink.flags = flags;
            netlink.sequence_number = sequence;
            let mut message = NetlinkMessage::new(netlink, NetlinkPayload::from(NetfilterMessage::new(header, inner)));
            message.finalize();
            let at = bytes.len();
            bytes.resize(at + message.buffer_len().next_multiple_of(4), 0);
            message.serialize(&mut bytes[at..at + message.buffer_len()]);
        };
        // The messages that begin and end a batch say in their header which part of
        // netfilter the batch is for.
        let bracket = || NetfilterHeader::new(NetfilterProtoFamily::Unspec, 0, NFNL_SUBSYS_NFTABLES);
        self.sequence = self.sequence.wrapping_add(1);
        push(self.sequence, NLM_F_REQUEST, bracket(), ControlMessage::BatchBegin.into());
        let first = self.sequence.wrapping_add(1);
        let count = messages.len() as u32;
        for (message, flags) in messages {
            self.sequence = self.sequence.wrapping_add(1);
            push(self.sequence, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | flags, NetfilterHeader::new(NetfilterProtoFamily::Inet, 0, 0), message.into());
        }
        self.sequence = self.sequence.wrapping_add(1);
        push(self.sequence, NLM_F_REQUEST, bracket(), ControlMessage::BatchEnd.into());
        self.socket.send(&bytes, 0)?;

        // Each message of the batch is acknowledged or refused. A batch with a message that
        // is refused changes nothing, and the first refusal is the batch's error.
        let mut answered = 0;
        let mut refused = None;
        let mut buffer = vec![0u8; 16 * 1024];
        while answered < count {
            let size = self.socket.recv(&mut &mut buffer[..], 0)?;
            let mut rest = &buffer[..size];
            while rest.len() >= 16 {
                let length = u32::from_ne_bytes(rest[..4].try_into().expect("four bytes")) as usize;
                let Some(message) = rest.get(..length).filter(|_| length >= 16) else {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "a netlink message that is cut short"));
                };
                rest = rest.get(length.next_multiple_of(4)..).unwrap_or(&[]);
                let sequence = u32::from_ne_bytes(message[8..12].try_into().expect("four bytes"));
                let kind = u16::from_ne_bytes(message[4..6].try_into().expect("two bytes"));
                // An answer is an error message, whose code is zero for an acknowledgement.
                if kind != libc::NLMSG_ERROR as u16 {
                    continue;
                }
                let code = message.get(16..20).map_or(0, |code| i32::from_ne_bytes(code.try_into().expect("four bytes")));
                // The message that begins a batch is answered only when the whole batch is
                // refused: by a kernel that has no nftables, which reads no further.
                if sequence == first.wrapping_sub(1) && code != 0 {
                    return Err(if -code == libc::EOPNOTSUPP { absent() } else { io::Error::from_raw_os_error(-code) });
                }
                if sequence.wrapping_sub(first) >= count {
                    continue;
                }
                answered += 1;
                if code != 0 && refused.is_none() {
                    refused = Some(io::Error::from_raw_os_error(-code));
                }
            }
        }
        refused.map_or(Ok(()), Err)
    }
}
