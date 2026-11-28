//! Policy rules over rtnetlink.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::sync::Arc;

use ipnet::IpNet;
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::route::RouteProtocol;
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange, RuleUidRange};
use netlink_packet_route::{AddressFamily, IpProtocol, RouteNetlinkMessage};

use super::netlink::{Events, Netlink, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_RULE};
use crate::Family;
use crate::rules::{Action, Rule};
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Shared, Watcher};

/// What the kernel reports for a rule that suppresses nothing.
const NO_SUPPRESSION: u32 = u32::MAX;

pub(crate) fn list() -> io::Result<Vec<Rule>> {
    Ok(Netlink::new()?
        .dump(RouteNetlinkMessage::GetRule(RuleMessage::default()))?
        .into_iter()
        .filter_map(|reply| match reply {
            RouteNetlinkMessage::NewRule(message) => rule(&message),
            _ => None,
        })
        .collect())
}

/// The rule a message describes, unless it is of another family than IPv4 and IPv6 or does
/// something the library has no name for.
fn rule(message: &RuleMessage) -> Option<Rule> {
    let header = &message.header;
    let (family, unspecified) = match header.family {
        AddressFamily::Inet => (Family::V4, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        AddressFamily::Inet6 => (Family::V6, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        _ => return None,
    };
    let mut table = u32::from(header.table);
    let mut goto = 0;
    let mut mark = None;
    let mut mask = u32::MAX;
    let mut from = IpNet::new(unspecified, header.src_len).ok().filter(|_| header.src_len > 0);
    let mut to = IpNet::new(unspecified, header.dst_len).ok().filter(|_| header.dst_len > 0);
    let mut rule = Rule::new(family, 0, Action::Nop);
    rule.invert = header.flags.contains(RuleFlags::Invert);
    for attribute in &message.attributes {
        match attribute {
            RuleAttribute::Priority(priority) => rule.priority = *priority,
            RuleAttribute::Table(number) => table = *number,
            RuleAttribute::Goto(priority) => goto = *priority,
            RuleAttribute::Source(ip) => from = IpNet::new(*ip, header.src_len).ok(),
            RuleAttribute::Destination(ip) => to = IpNet::new(*ip, header.dst_len).ok(),
            RuleAttribute::Iifname(name) => rule.input = Some(name.clone()),
            RuleAttribute::Oifname(name) => rule.output = Some(name.clone()),
            RuleAttribute::FwMark(value) => mark = Some(*value),
            RuleAttribute::FwMask(value) => mask = *value,
            RuleAttribute::UidRange(range) => rule.users = Some(range.start..=range.end),
            RuleAttribute::IpProtocol(protocol) => rule.protocol = Some(u8::from(*protocol)),
            RuleAttribute::SourcePortRange(range) => rule.source_ports = Some(range.start..=range.end),
            RuleAttribute::DestinationPortRange(range) => rule.destination_ports = Some(range.start..=range.end),
            RuleAttribute::SuppressPrefixLen(length) if *length != NO_SUPPRESSION => rule.suppress_prefix_length = u8::try_from(*length).ok(),
            RuleAttribute::Protocol(protocol) => rule.origin = u8::from(*protocol),
            _ => {}
        }
    }
    rule.from = from;
    rule.to = to;
    rule.mark = mark.map(|value| (value, mask));
    rule.action = match header.action {
        RuleAction::ToTable => Action::Table(table),
        RuleAction::Goto => Action::Goto(goto),
        RuleAction::Nop => Action::Nop,
        RuleAction::Blackhole => Action::Blackhole,
        RuleAction::Unreachable => Action::Unreachable,
        RuleAction::Prohibit => Action::Prohibit,
        _ => return None,
    };
    Some(rule)
}

fn message(rule: &Rule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = match rule.family {
        Family::V4 => AddressFamily::Inet,
        Family::V6 => AddressFamily::Inet6,
    };
    if rule.invert {
        message.header.flags = RuleFlags::Invert;
    }
    message.attributes.push(RuleAttribute::Priority(rule.priority));
    match rule.action {
        Action::Table(table) => {
            message.header.action = RuleAction::ToTable;
            // The header holds a table in one byte; a larger number goes into an attribute.
            message.header.table = u8::try_from(table).unwrap_or(0);
            message.attributes.push(RuleAttribute::Table(table));
        }
        Action::Goto(priority) => {
            message.header.action = RuleAction::Goto;
            message.attributes.push(RuleAttribute::Goto(priority));
        }
        Action::Nop => message.header.action = RuleAction::Nop,
        Action::Blackhole => message.header.action = RuleAction::Blackhole,
        Action::Unreachable => message.header.action = RuleAction::Unreachable,
        Action::Prohibit => message.header.action = RuleAction::Prohibit,
    }
    if let Some(from) = rule.from {
        message.header.src_len = from.prefix_len();
        message.attributes.push(RuleAttribute::Source(from.addr()));
    }
    if let Some(to) = rule.to {
        message.header.dst_len = to.prefix_len();
        message.attributes.push(RuleAttribute::Destination(to.addr()));
    }
    if let Some(name) = &rule.input {
        message.attributes.push(RuleAttribute::Iifname(name.clone()));
    }
    if let Some(name) = &rule.output {
        message.attributes.push(RuleAttribute::Oifname(name.clone()));
    }
    if let Some((value, mask)) = rule.mark {
        message.attributes.push(RuleAttribute::FwMark(value));
        message.attributes.push(RuleAttribute::FwMask(mask));
    }
    if let Some(users) = &rule.users {
        message.attributes.push(RuleAttribute::UidRange(RuleUidRange { start: *users.start(), end: *users.end() }));
    }
    if let Some(protocol) = rule.protocol {
        message.attributes.push(RuleAttribute::IpProtocol(IpProtocol::from(protocol)));
    }
    if let Some(ports) = &rule.source_ports {
        message.attributes.push(RuleAttribute::SourcePortRange(RulePortRange { start: *ports.start(), end: *ports.end() }));
    }
    if let Some(ports) = &rule.destination_ports {
        message.attributes.push(RuleAttribute::DestinationPortRange(RulePortRange { start: *ports.start(), end: *ports.end() }));
    }
    if let Some(length) = rule.suppress_prefix_length {
        message.attributes.push(RuleAttribute::SuppressPrefixLen(u32::from(length)));
    }
    if rule.origin != 0 {
        message.attributes.push(RuleAttribute::Protocol(RouteProtocol::from(rule.origin)));
    }
    message
}

/// A kernel keeps a rule without the conditions it does not know, as Linux before 4.17 does
/// with the protocol, the ports and the origin: the rule it kept would match more packets
/// than the one that was asked for. Such a rule is taken away again, by a removal whose same
/// conditions the kernel passes over as well.
pub(crate) fn add(rule: &Rule) -> io::Result<()> {
    Netlink::new()?.request(RouteNetlinkMessage::NewRule(message(rule)), NLM_F_CREATE | NLM_F_EXCL)?;
    if list()?.contains(rule) {
        return Ok(());
    }
    remove(rule)?;
    Err(io::Error::new(io::ErrorKind::Unsupported, "this kernel keeps the rule without some of its conditions"))
}

pub(crate) fn remove(rule: &Rule) -> io::Result<()> {
    Netlink::new()?.request(RouteNetlinkMessage::DelRule(message(rule)), 0).map(drop)
}

/// The groups that tell of rules. Rules are few, and whatever a group says they are read
/// again.
struct RuleSource {
    events: Events,
    shared: Arc<Shared<Rule>>,
}

impl Source for RuleSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let result = self.events.drain(|_, _| {}).and_then(|_| list());
        match result {
            Ok(rules) => {
                self.shared.replace(rules);
                Ok(())
            }
            Err(error) => {
                self.shared.fail(&error);
                Err(error)
            }
        }
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Rule>> {
    let events = Events::new(&[RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_RULE])?;
    let shared = Shared::new(list()?);
    let registration = poller::register(RuleSource { events, shared: shared.clone() })?;
    Ok(Watcher::new(shared, registration))
}
