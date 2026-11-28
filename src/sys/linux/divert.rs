//! Sending traffic into an interface on Linux and Android: a routing table of its own with the
//! routes into the interface, and policy rules that say which packets are looked up in it.
//!
//! The rules take ten priorities from the one the builder names, `B`. Both families have the
//! same, as far as each is carried:
//!
//! | priority | rule | what for |
//! | --- | --- | --- |
//! | `B` | from the interface itself, with the mark, of an excluded user, from an excluded input: go to `B+9` | these stay as they are |
//! | `B+1` | to a port that passes the local routes: go to `B+3` | |
//! | `B+2` | the main table, without its default routes | the networks the host is on directly |
//! | `B+3` | forwarded packets; IPv4 packets without a source address yet; packets from an address of the interface: the table | |
//! | `B+4` | IPv6 packets that have a source address: go to `B+9` | |
//! | `B+5` | IPv6 packets of the host: the table | those without a source address yet |
//! | `B+9` | nothing | where the others go to |
//!
//! A packet of a socket that was bound to another interface finds no route in the table,
//! whose routes all leave through the one interface, and goes on to the tables after it. A
//! packet that already has a source address of another interface, as the answers of a server
//! on this host have, is not looked up in the table at all. Under the strict setting, a
//! family that is not carried gets one rule at `B+1` that refuses its packets.

use std::io;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;

use ipnet::IpNet;

use super::netlink::{Events, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_RULE, RTNLGRP_LINK};
use super::{links, nft, routes, rules, xtables};
use crate::divert::{Builder, Linux};
use crate::routes::{Origin, Route};
use crate::rules::{Action, Rule};
use crate::sys::unix::poller::{self, Registration, Source};
use crate::{Family, state};

/// The number that marks the routes and the rules of an installation as the library's: one
/// that no routing program has taken.
pub(crate) const ORIGIN: u8 = 173;

/// How many priorities the rules take.
const SPAN: u32 = 10;

pub(crate) struct Installed {
    plan: Arc<Plan>,
    /// What keeps the rules as planned while the system changes.
    registration: Registration,
    /// What hands the TCP connections to a listener of the host, if they are.
    redirect: Option<Redirect>,
    state: Option<PathBuf>,
}

/// What hands the TCP connections bound for the interface to a listener of the host: a table
/// of nftables, or rules of iptables in a kernel that has no nftables.
enum Redirect {
    Nft(nft::Table),
    Xtables(xtables::Rules),
}

impl Redirect {
    fn install(name: &str, link: &str, port: u16) -> io::Result<Redirect> {
        match nft::Table::install(name, link, port) {
            Err(error) if nft::is_absent(&error) => xtables::Rules::install(link, port).map(Redirect::Xtables),
            table => table.map(Redirect::Nft),
        }
    }

    /// Removes what an earlier run left of a redirection with these names.
    fn clear(name: &str, link: &str, port: u16) -> io::Result<()> {
        match nft::Table::clear(name) {
            Err(error) if nft::is_absent(&error) => xtables::Rules::clear(link, port),
            cleared => cleared,
        }
    }

    fn remove(self) -> io::Result<()> {
        match self {
            Redirect::Nft(table) => table.remove(),
            Redirect::Xtables(rules) => rules.remove(),
        }
    }
}

/// What is to be in the system for as long as the installation stands.
struct Plan {
    link: u32,
    /// The prefixes whose traffic goes into the interface.
    prefixes: Vec<IpNet>,
    strict: bool,
    options: Linux,
    /// The users whose traffic stays as it is.
    excluded_users: Vec<RangeInclusive<u32>>,
}

impl Installed {
    pub fn install(builder: Builder) -> io::Result<Installed> {
        if let Some(path) = &builder.state {
            for line in state::read(path)? {
                let numbers: Option<Vec<u32>> = line.iter().skip(1).map(|word| word.parse().ok()).collect();
                match (line.iter().map(String::as_str).collect::<Vec<_>>().as_slice(), numbers.as_deref()) {
                    (["linux", ..], Some([table, priority])) => clear(*table, *priority)?,
                    (["redirect", name, link, port], _) => Redirect::clear(name, link, port.parse().map_err(|_| state::unknown(&line))?)?,
                    _ => return Err(state::unknown(&line)),
                }
            }
        }
        let plan = Arc::new(Plan {
            link: builder.link,
            prefixes: crate::cover(&builder.include, &builder.exclude),
            strict: builder.strict,
            excluded_users: excluded_users(&builder.linux.include_users, &builder.linux.exclude_users),
            options: builder.linux,
        });
        // The interface has to be there to begin with.
        let link = links::get(plan.link)?;
        let redirect = plan.options.redirect.clone();
        if let Some(path) = &builder.state {
            let mut lines = vec![format!("linux {} {}", plan.options.table, plan.options.priority)];
            lines.extend(redirect.iter().map(|(port, name)| format!("redirect {name} {} {port}", link.name)));
            state::write(path, &lines)?;
        }
        // Listening begins before the first look at the system, so that no change falls
        // between the two.
        let events = Events::new(&[RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_RULE, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR, RTNLGRP_LINK])?;
        if let Err(error) = plan.reconcile() {
            let _ = clear(plan.options.table, plan.options.priority);
            return Err(error);
        }
        let redirect = match redirect.map(|(port, name)| Redirect::install(&name, &link.name, port)).transpose() {
            Ok(redirect) => redirect,
            Err(error) => {
                let _ = clear(plan.options.table, plan.options.priority);
                return Err(error);
            }
        };
        let registration = poller::register(Keeper { events, plan: plan.clone() })?;
        Ok(Installed { plan, registration, redirect, state: builder.state })
    }

    /// Removes everything that was installed, also after something failed to go, and returns
    /// the first failure. The file that keeps what was installed goes only with all of it: the
    /// next installation with the file removes what is left.
    pub fn remove(self) -> io::Result<()> {
        // Nothing puts the rules back once the keeper is gone.
        drop(self.registration);
        let redirected = self.redirect.map_or(Ok(()), Redirect::remove);
        let cleared = clear(self.plan.options.table, self.plan.options.priority);
        redirected.and(cleared)?;
        self.state.as_deref().map_or(Ok(()), state::remove)
    }
}

/// Whether a rule is one an installation with the first priority `priority` made.
fn ours(rule: &Rule, priority: u32) -> bool {
    rule.origin == ORIGIN && (priority..priority + SPAN).contains(&rule.priority)
}

/// Removes every rule and every route an installation with these numbers made, also after one
/// failed to go, and returns the first failure.
fn clear(table: u32, priority: u32) -> io::Result<()> {
    let mut removed: Vec<io::Result<()>> = rules::list()?.iter().filter(|rule| ours(rule, priority)).map(|rule| gone(rules::remove(rule))).collect();
    match routes::list() {
        Ok(listed) => removed.extend(listed.iter().filter(|route| route.table == table && route.origin == Origin::Other(ORIGIN)).map(|route| gone(routes::remove(route)))),
        Err(error) => removed.push(Err(error)),
    }
    removed.into_iter().collect()
}

/// A thing that is no longer there needs no removing.
fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound && error.raw_os_error() != Some(libc::ENOENT) => Err(error),
        _ => Ok(()),
    }
}

/// The users whose traffic stays as it is: those that were excluded, and with users to
/// include every other user. The ranges come in order and neither touch nor overlap.
fn excluded_users(include: &[RangeInclusive<u32>], exclude: &[RangeInclusive<u32>]) -> Vec<RangeInclusive<u32>> {
    // The last number stands for no user at all, and the kernel takes no range that ends
    // with it.
    const LAST: u32 = u32::MAX - 1;
    let merged = |ranges: &[RangeInclusive<u32>]| {
        let mut ranges: Vec<(u32, u32)> = ranges.iter().filter(|range| !range.is_empty()).map(|range| (*range.start(), (*range.end()).min(LAST))).collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some((_, last)) if start <= last.saturating_add(1) => *last = (*last).max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    };
    let mut excluded: Vec<RangeInclusive<u32>> = exclude.to_vec();
    let included = merged(include);
    if !included.is_empty() {
        let mut next = 0u32;
        for (start, end) in included {
            if start > next {
                excluded.push(next..=start - 1);
            }
            next = end.saturating_add(1);
        }
        if next <= LAST {
            excluded.push(next..=LAST);
        }
    }
    merged(&excluded).into_iter().map(|(start, end)| start..=end).collect()
}

impl Plan {
    /// The rules and the routes that are to be there, as the interface is now.
    fn wanted(&self) -> io::Result<(Vec<Rule>, Vec<Route>)> {
        let link = match links::get(self.link) {
            Ok(link) => link,
            // An interface that is gone carries nothing, and nothing is refused for it.
            Err(error) if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENODEV) => return Ok((Vec::new(), Vec::new())),
            Err(error) => return Err(error),
        };
        let table = self.options.table;
        let first = self.options.priority;
        let end = first + SPAN - 1;
        let mut wanted_rules = Vec::new();
        let mut wanted_routes = Vec::new();
        for family in [Family::V4, Family::V6] {
            let of_family = |ip: &IpAddr| Family::of(ip) == family;
            let prefixes: Vec<IpNet> = self.prefixes.iter().copied().filter(|net| of_family(&net.addr())).collect();
            // The prefixes of the addresses the interface sends from.
            let mut own: Vec<IpNet> = link.addresses.iter().map(|address| address.net).filter(|net| of_family(&net.addr()) && !link_local(&net.addr())).map(|net| net.trunc()).collect();
            own.sort_unstable();
            own.dedup();
            let carried = !prefixes.is_empty() && !own.is_empty();
            if !carried && !self.strict {
                continue;
            }
            let rule = |priority: u32, action: Action| Rule::new(family, priority, action).origin(ORIGIN);
            wanted_rules.push(rule(first, Action::Goto(end)).input(&link.name));
            if let Some((value, mask)) = self.options.mark {
                wanted_rules.push(rule(first, Action::Goto(end)).mark(value, mask));
            }
            for users in &self.excluded_users {
                wanted_rules.push(rule(first, Action::Goto(end)).users(users.clone()));
            }
            for name in &self.options.exclude_inputs {
                wanted_rules.push(rule(first, Action::Goto(end)).input(name));
            }
            wanted_rules.push(rule(end, Action::Nop));
            if !carried {
                wanted_rules.push(rule(first + 1, Action::Unreachable));
                continue;
            }
            if self.options.local_routes {
                for port in &self.options.past_local_routes {
                    wanted_rules.push(rule(first + 1, Action::Goto(first + 3)).destination_ports(*port..=*port));
                }
                wanted_rules.push(rule(first + 2, Action::Table(routes::MAIN)).suppress_prefix_length(0));
            }
            if self.options.include_inputs.is_empty() {
                wanted_rules.push(rule(first + 3, Action::Table(table)).input("lo").inverted());
            } else {
                for name in &self.options.include_inputs {
                    wanted_rules.push(rule(first + 3, Action::Table(table)).input(name));
                }
            }
            for net in &own {
                wanted_rules.push(rule(first + 3, Action::Table(table)).input("lo").from(*net));
            }
            match family {
                // A packet of the host that has no source address yet asks with none.
                Family::V4 => wanted_rules.push(rule(first + 3, Action::Table(table)).input("lo").from("0.0.0.0/32".parse().expect("a prefix"))),
                // The kernel matches no rule with a source prefix against such a packet of
                // IPv6: the two halves of all addresses are every packet that has a source.
                Family::V6 => {
                    for half in ["::/1", "8000::/1"] {
                        wanted_rules.push(rule(first + 4, Action::Goto(end)).input("lo").from(half.parse().expect("a prefix")));
                    }
                    wanted_rules.push(rule(first + 5, Action::Table(table)).input("lo"));
                }
            }
            wanted_routes.extend(prefixes.iter().map(|net| Route::new(*net).link(self.link).table(table).origin(Origin::Other(ORIGIN))));
        }
        Ok((wanted_rules, wanted_routes))
    }

    /// Makes the system as planned: adds what is missing and removes what is the library's
    /// and not planned.
    fn reconcile(&self) -> io::Result<()> {
        let (mut wanted_rules, wanted_routes) = self.wanted()?;
        let table = self.options.table;
        let there: Vec<Route> = routes::list()?.into_iter().filter(|route| route.table == table && route.origin == Origin::Other(ORIGIN)).collect();
        for route in &wanted_routes {
            if !there.iter().any(|other| other.destination == route.destination && other.link == route.link) {
                routes::replace(route)?;
            }
        }
        for route in &there {
            if !wanted_routes.iter().any(|other| other.destination == route.destination && other.link == route.link) {
                gone(routes::remove(route))?;
            }
        }
        let there: Vec<Rule> = rules::list()?.into_iter().filter(|rule| ours(rule, self.options.priority)).collect();
        // A rule that another goes on with is there before the other.
        wanted_rules.sort_by_key(|rule| std::cmp::Reverse(rule.priority));
        for rule in &wanted_rules {
            if !there.contains(rule) {
                match rules::add(rule) {
                    Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
                    _ => {}
                }
            }
        }
        for rule in &there {
            if !wanted_rules.contains(rule) {
                gone(rules::remove(rule))?;
            }
        }
        Ok(())
    }
}

fn link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// Looks at the system again whenever a rule, an address or an interface changed: another
/// program may have removed the rules, and the rules name the addresses of the interface.
struct Keeper {
    events: Events,
    plan: Arc<Plan>,
}

impl Source for Keeper {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        self.events.drain(|_, _| {})?;
        // What cannot be put right now is tried again at the next change.
        let _ = self.plan.reconcile();
        Ok(())
    }

    fn fail(&mut self, _error: &io::Error) {}
}

#[cfg(test)]
// A list of ranges of users may hold one range.
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    #[test]
    fn excluded_users_are_what_was_excluded() {
        assert_eq!(excluded_users(&[], &[]), []);
        assert_eq!(excluded_users(&[], &[1000..=1999, 0..=0, 1500..=2500, 2501..=2600]), [0..=0, 1000..=2600]);
    }

    #[test]
    fn with_users_to_include_every_other_user_is_excluded() {
        assert_eq!(excluded_users(&[1000..=1999], &[]), [0..=999, 2000..=u32::MAX - 1]);
        assert_eq!(excluded_users(&[0..=10, 20..=30], &[25..=40]), [11..=19, 25..=u32::MAX - 1]);
        assert_eq!(excluded_users(&[0..=u32::MAX], &[]), []);
        assert_eq!(excluded_users(&[5..=u32::MAX], &[7..=7]), [0..=4, 7..=7]);
    }
}
