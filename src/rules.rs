//! The policy rules of Linux and Android: which routing table a packet is looked up in.

use std::io;
use std::ops::RangeInclusive;

use ipnet::IpNet;

use crate::Family;
use crate::sys;
use crate::watch::{Item, Watcher};

/// What a rule does with a packet it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Action {
    /// Looks the packet up in this table, and goes on with the next rule if the table has no
    /// route for it.
    Table(u32),
    /// Goes on with the rule of this priority.
    Goto(u32),
    /// Goes on with the next rule.
    Nop,
    /// Drops the packet without a word.
    Blackhole,
    /// Drops the packet and answers that the destination cannot be reached.
    Unreachable,
    /// Drops the packet and answers that reaching the destination is not allowed.
    Prohibit,
}

/// A policy rule as the system has it, or as it is to be added. A rule matches a packet that
/// meets every condition it names.
///
/// ```
/// use hostnet::rules::{Action, Rule};
/// let rule = Rule::new(hostnet::Family::V4, 9000, Action::Table(2023)).mark(0x2023, u32::MAX).inverted();
/// assert!(rule.invert);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rule {
    /// The family of the packets the rule is for.
    pub family: Family,
    /// Where the rule stands among the others; the lowest is tried first.
    pub priority: u32,
    /// What the rule does with a packet it matches.
    pub action: Action,
    /// The rule matches the packets that do not meet its conditions.
    pub invert: bool,
    /// The packet comes from these addresses.
    pub from: Option<IpNet>,
    /// The packet goes to these addresses.
    pub to: Option<IpNet>,
    /// The packet arrived on the interface of this name; `lo` for packets of the host itself.
    pub input: Option<String>,
    /// The packet is of a socket bound to the interface of this name.
    pub output: Option<String>,
    /// The packet's mark, under the mask, is this value: `(value, mask)`.
    pub mark: Option<(u32, u32)>,
    /// The packet is of a socket of one of these users.
    pub users: Option<RangeInclusive<u32>>,
    /// The packet carries this protocol, by its number in the IP header.
    pub protocol: Option<u8>,
    /// The packet's source port is one of these.
    pub source_ports: Option<RangeInclusive<u16>>,
    /// The packet's destination port is one of these.
    pub destination_ports: Option<RangeInclusive<u16>>,
    /// A route the table gives is taken only if its prefix is longer than this: with 0, the
    /// table's default route does not count.
    pub suppress_prefix_length: Option<u8>,
    /// Who made the rule, by the number Linux keeps for it, the same numbers as for routes;
    /// 0 for a rule that does not say.
    pub origin: u8,
}

impl Rule {
    /// A rule for every packet of `family`, to be given conditions.
    pub fn new(family: Family, priority: u32, action: Action) -> Rule {
        Rule {
            family,
            priority,
            action,
            invert: false,
            from: None,
            to: None,
            input: None,
            output: None,
            mark: None,
            users: None,
            protocol: None,
            source_ports: None,
            destination_ports: None,
            suppress_prefix_length: None,
            origin: 0,
        }
    }

    /// The rule for the packets that do not meet its conditions.
    pub fn inverted(mut self) -> Rule {
        self.invert = true;
        self
    }

    /// The rule for packets from these addresses.
    pub fn from(mut self, net: IpNet) -> Rule {
        self.from = Some(net.trunc());
        self
    }

    /// The rule for packets to these addresses.
    pub fn to(mut self, net: IpNet) -> Rule {
        self.to = Some(net.trunc());
        self
    }

    /// The rule for packets that arrived on this interface.
    pub fn input(mut self, name: &str) -> Rule {
        self.input = Some(name.to_owned());
        self
    }

    /// The rule for packets of sockets bound to this interface.
    pub fn output(mut self, name: &str) -> Rule {
        self.output = Some(name.to_owned());
        self
    }

    /// The rule for packets whose mark is `value` under `mask`.
    pub fn mark(mut self, value: u32, mask: u32) -> Rule {
        self.mark = Some((value, mask));
        self
    }

    /// The rule for packets of sockets of these users.
    pub fn users(mut self, users: RangeInclusive<u32>) -> Rule {
        self.users = Some(users);
        self
    }

    /// The rule for packets of this protocol.
    pub fn protocol(mut self, protocol: u8) -> Rule {
        self.protocol = Some(protocol);
        self
    }

    /// The rule for packets from these ports.
    pub fn source_ports(mut self, ports: RangeInclusive<u16>) -> Rule {
        self.source_ports = Some(ports);
        self
    }

    /// The rule for packets to these ports.
    pub fn destination_ports(mut self, ports: RangeInclusive<u16>) -> Rule {
        self.destination_ports = Some(ports);
        self
    }

    /// The rule taking from its table only routes whose prefix is longer than `length`.
    pub fn suppress_prefix_length(mut self, length: u8) -> Rule {
        self.suppress_prefix_length = Some(length);
        self
    }

    /// The rule made by this source.
    pub fn origin(mut self, origin: u8) -> Rule {
        self.origin = origin;
        self
    }
}

/// The conditions of a rule in a form that has an order.
type Conditions = (
    bool,
    Option<IpNet>,
    Option<IpNet>,
    Option<String>,
    Option<String>,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    Option<u8>,
    Option<(u16, u16)>,
    Option<(u16, u16)>,
    Option<u8>,
    u8,
);

/// Everything of a rule tells it from the others: the system keeps two rules that differ in
/// anything, at the same priority too.
impl Item for Rule {
    type Key = (Family, u32, Action, Conditions);

    fn key(&self) -> Self::Key {
        let ends = |range: &RangeInclusive<u16>| (*range.start(), *range.end());
        let conditions = (
            self.invert,
            self.from,
            self.to,
            self.input.clone(),
            self.output.clone(),
            self.mark,
            self.users.as_ref().map(|users| (*users.start(), *users.end())),
            self.protocol,
            self.source_ports.as_ref().map(ends),
            self.destination_ports.as_ref().map(ends),
            self.suppress_prefix_length,
            self.origin,
        );
        (self.family, self.priority, self.action, conditions)
    }
}

/// Every rule of the host, IPv4 before IPv6, each family in the order the system tries them.
pub fn list() -> io::Result<Vec<Rule>> {
    let mut rules = sys::rules::list()?;
    rules.sort_by_cached_key(Item::key);
    Ok(rules)
}

/// Adds a rule. Fails if the system has the same rule, and with
/// [`io::ErrorKind::Unsupported`] on a kernel that does not know one of its conditions, as
/// Linux before 4.17 does not know the protocol, the ports and the origin of a rule.
pub fn add(rule: &Rule) -> io::Result<()> {
    sys::rules::add(rule).map_err(|error| io::Error::new(error.kind(), format!("adding the rule of priority {}: {error}", rule.priority)))
}

/// Removes the rule that is the same as `rule`.
pub fn remove(rule: &Rule) -> io::Result<()> {
    sys::rules::remove(rule).map_err(|error| io::Error::new(error.kind(), format!("removing the rule of priority {}: {error}", rule.priority)))
}

/// Watches the rules.
pub fn watch() -> io::Result<Watcher<Rule>> {
    sys::rules::watch()
}
