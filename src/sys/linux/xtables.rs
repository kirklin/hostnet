//! A rule of iptables that hands the TCP connections bound for an interface to a listener of
//! this host, for a kernel that has no nftables, as the kernels of Android have none:
//!
//! ```text
//! iptables  -t nat -I OUTPUT -o <interface> -p tcp -j REDIRECT --to-ports <port>
//! ip6tables -t nat -I OUTPUT -o <interface> -p tcp -j REDIRECT --to-ports <port>
//! ```
//!
//! The kernel hands out a table of iptables whole and takes it back whole. A table is a row
//! of entries, each a rule; a rule that sends a packet to another place of the table names
//! the place by its distance from the table's beginning, and so does the table for where
//! each of its chains begins and ends. Putting a rule in moves everything behind it, and
//! every such distance that leads behind it is moved along.
//!
//! A family whose kernel has no `nat` table is left as it is; its connections arrive in the
//! interface. So do the connections the host forwards, in both families: iptables decides
//! about them before their route is known.

use std::ffi::c_int;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use socket2::{Domain, Protocol, Socket, Type};

const TABLE: &[u8] = b"nat";
/// How many places of the kernel a table may hold chains for, and which of them is the one
/// for the packets this host sends.
const HOOKS: usize = 5;
const OUTPUT: usize = 3;

const SO_GET_INFO: c_int = 64;
const SO_GET_ENTRIES: c_int = 65;
const SO_SET_REPLACE: c_int = 64;
const SO_SET_ADD_COUNTERS: c_int = 65;

const TCP: u16 = 6;
/// A redirection names a port.
const NF_NAT_RANGE_PROTO_SPECIFIED: u32 = 1 << 1;
/// An entry of IPv6 says with this that it names a protocol.
const IP6T_F_PROTO: u8 = 1;

/// The file every program that changes the tables locks while it does.
#[cfg(target_os = "android")]
const LOCK: &str = "/system/etc/xtables.lock";
#[cfg(not(target_os = "android"))]
const LOCK: &str = "/run/xtables.lock";

/// How many packets and bytes a rule has met.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Counters {
    packets: u64,
    bytes: u64,
}

/// `struct ipt_getinfo` and `struct ip6t_getinfo`.
#[repr(C)]
struct Info {
    name: [u8; 32],
    valid_hooks: u32,
    hook_entry: [u32; HOOKS],
    underflow: [u32; HOOKS],
    num_entries: u32,
    size: u32,
}

/// `struct ipt_get_entries` and `struct ip6t_get_entries`, up to the entries.
#[repr(C)]
struct Entries<E> {
    name: [u8; 32],
    size: u32,
    entries: [E; 0],
}

/// `struct ipt_replace` and `struct ip6t_replace`, up to the entries.
#[repr(C)]
struct Replace<E> {
    name: [u8; 32],
    valid_hooks: u32,
    num_entries: u32,
    size: u32,
    hook_entry: [u32; HOOKS],
    underflow: [u32; HOOKS],
    num_counters: u32,
    counters: *mut Counters,
    entries: [E; 0],
}

/// `struct xt_counters_info`, up to the counters.
#[repr(C)]
struct CountersInfo {
    name: [u8; 32],
    num_counters: u32,
    counters: [Counters; 0],
}

/// `struct xt_entry_target`, as programs write it.
#[repr(C)]
struct Target {
    size: u16,
    name: [u8; 29],
    revision: u8,
}

/// `struct ipt_entry`.
#[repr(C)]
struct Entry4 {
    source: [u8; 4],
    destination: [u8; 4],
    source_mask: [u8; 4],
    destination_mask: [u8; 4],
    input: [u8; 16],
    output: [u8; 16],
    input_mask: [u8; 16],
    output_mask: [u8; 16],
    protocol: u16,
    flags: u8,
    inverted: u8,
    cache: u32,
    target_offset: u16,
    next_offset: u16,
    come_from: u32,
    counters: Counters,
}

/// `struct ip6t_entry`.
#[repr(C)]
struct Entry6 {
    source: [u8; 16],
    destination: [u8; 16],
    source_mask: [u8; 16],
    destination_mask: [u8; 16],
    input: [u8; 16],
    output: [u8; 16],
    input_mask: [u8; 16],
    output_mask: [u8; 16],
    protocol: u16,
    class: u8,
    flags: u8,
    inverted: u8,
    cache: u32,
    target_offset: u16,
    next_offset: u16,
    come_from: u32,
    counters: Counters,
}

/// What the two families have each their own of.
trait Entry: Sized {
    const DOMAIN: Domain;
    /// The level of the socket options that read and write the tables.
    const LEVEL: c_int;
    /// Where an entry stops saying which packets it is for.
    const CONDITIONS: usize;
    const TARGET_OFFSET: usize;
    const NEXT_OFFSET: usize;

    /// The entry that redirects the TCP connections that leave by `link` to `port`.
    fn rule(link: &str, port: u16) -> Vec<u8>;
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// An entry with no conditions yet and room for a target with `data` bytes of its own,
/// which begin at the place returned.
fn blank<E: Entry>(data: usize) -> (Vec<u8>, usize) {
    let head = size_of::<E>();
    let target = (size_of::<Target>() + data).next_multiple_of(align_of::<u64>());
    let mut bytes = vec![0u8; head + target];
    put(&mut bytes, E::TARGET_OFFSET, &(head as u16).to_ne_bytes());
    put(&mut bytes, E::NEXT_OFFSET, &((head + target) as u16).to_ne_bytes());
    put(&mut bytes, head + offset_of!(Target, size), &(target as u16).to_ne_bytes());
    put(&mut bytes, head + offset_of!(Target, name), b"REDIRECT");
    (bytes, head + size_of::<Target>())
}

/// The name of an interface and the mask that has the whole name compared, its end too.
fn named(bytes: &mut [u8], name_at: usize, mask_at: usize, link: &str) {
    put(bytes, name_at, link.as_bytes());
    put(bytes, mask_at, &vec![0xff; link.len() + 1]);
}

impl Entry for Entry4 {
    const DOMAIN: Domain = Domain::IPV4;
    const LEVEL: c_int = libc::IPPROTO_IP;
    const CONDITIONS: usize = offset_of!(Entry4, cache);
    const TARGET_OFFSET: usize = offset_of!(Entry4, target_offset);
    const NEXT_OFFSET: usize = offset_of!(Entry4, next_offset);

    fn rule(link: &str, port: u16) -> Vec<u8> {
        // `struct nf_nat_ipv4_multi_range_compat`: how many ranges, one; then the range,
        // which is its flags, two addresses and two ports.
        let (mut bytes, data) = blank::<Entry4>(20);
        named(&mut bytes, offset_of!(Entry4, output), offset_of!(Entry4, output_mask), link);
        put(&mut bytes, offset_of!(Entry4, protocol), &TCP.to_ne_bytes());
        put(&mut bytes, data, &1u32.to_ne_bytes());
        put(&mut bytes, data + 4, &NF_NAT_RANGE_PROTO_SPECIFIED.to_ne_bytes());
        put(&mut bytes, data + 16, &port.to_be_bytes());
        put(&mut bytes, data + 18, &port.to_be_bytes());
        bytes
    }
}

impl Entry for Entry6 {
    const DOMAIN: Domain = Domain::IPV6;
    const LEVEL: c_int = libc::IPPROTO_IPV6;
    const CONDITIONS: usize = offset_of!(Entry6, cache);
    const TARGET_OFFSET: usize = offset_of!(Entry6, target_offset);
    const NEXT_OFFSET: usize = offset_of!(Entry6, next_offset);

    fn rule(link: &str, port: u16) -> Vec<u8> {
        // `struct nf_nat_range`: its flags, two addresses and two ports.
        let (mut bytes, data) = blank::<Entry6>(40);
        named(&mut bytes, offset_of!(Entry6, output), offset_of!(Entry6, output_mask), link);
        put(&mut bytes, offset_of!(Entry6, protocol), &TCP.to_ne_bytes());
        put(&mut bytes, offset_of!(Entry6, flags), &[IP6T_F_PROTO]);
        put(&mut bytes, data, &NF_NAT_RANGE_PROTO_SPECIFIED.to_ne_bytes());
        put(&mut bytes, data + 36, &port.to_be_bytes());
        put(&mut bytes, data + 38, &port.to_be_bytes());
        bytes
    }
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "a table of iptables that does not hold together")
}

fn number<const N: usize>(bytes: &[u8], at: usize) -> io::Result<[u8; N]> {
    bytes.get(at..at + N).and_then(|bytes| bytes.try_into().ok()).ok_or_else(malformed)
}

/// The `nat` table of one family as the kernel handed it out, and as it is to be handed back.
struct Table {
    valid_hooks: u32,
    hook_entry: [u32; HOOKS],
    underflow: [u32; HOOKS],
    entries: Vec<u8>,
    /// For each entry, which entry it was when the table was read; none for a new one.
    origins: Vec<Option<usize>>,
    /// How many entries the table had when it was read.
    read: usize,
}

fn name() -> [u8; 32] {
    let mut name = [0u8; 32];
    name[..TABLE.len()].copy_from_slice(TABLE);
    name
}

impl Table {
    /// Reads the table, or none from a kernel that has no such table.
    fn read<E: Entry>(socket: &Socket) -> io::Result<Option<Table>> {
        // The table may change between the two questions; the second then fails, and both
        // are asked again.
        for _ in 0..16 {
            let mut info = Info { name: name(), valid_hooks: 0, hook_entry: [0; HOOKS], underflow: [0; HOOKS], num_entries: 0, size: 0 };
            let mut length = size_of::<Info>() as libc::socklen_t;
            // SAFETY: the kernel writes no more than `length` bytes, which the value has.
            if unsafe { libc::getsockopt(socket.as_raw_fd(), E::LEVEL, SO_GET_INFO, (&raw mut info).cast(), &raw mut length) } != 0 {
                let error = io::Error::last_os_error();
                // No such table, and no iptables at all.
                return match error.raw_os_error() {
                    Some(libc::ENOENT | libc::ENOPROTOOPT) => Ok(None),
                    _ => Err(error),
                };
            }
            let head = size_of::<Entries<E>>();
            let mut buffer = vec![0u8; head + info.size as usize];
            put(&mut buffer, offset_of!(Entries<E>, name), &name());
            put(&mut buffer, offset_of!(Entries<E>, size), &info.size.to_ne_bytes());
            let mut length = buffer.len() as libc::socklen_t;
            // SAFETY: the kernel writes no more than `length` bytes, which the buffer has.
            if unsafe { libc::getsockopt(socket.as_raw_fd(), E::LEVEL, SO_GET_ENTRIES, buffer.as_mut_ptr().cast(), &raw mut length) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EAGAIN) {
                    continue;
                }
                return Err(error);
            }
            let table = Table {
                valid_hooks: info.valid_hooks,
                hook_entry: info.hook_entry,
                underflow: info.underflow,
                entries: buffer.split_off(head),
                origins: (0..info.num_entries as usize).map(Some).collect(),
                read: info.num_entries as usize,
            };
            if table.offsets::<E>()?.len() != table.read {
                return Err(malformed());
            }
            return Ok(Some(table));
        }
        Err(io::Error::new(io::ErrorKind::ResourceBusy, "the tables of iptables keep changing"))
    }

    /// Where each entry begins.
    fn offsets<E: Entry>(&self) -> io::Result<Vec<usize>> {
        let mut offsets = Vec::new();
        let mut at = 0;
        while at < self.entries.len() {
            let next = usize::from(u16::from_ne_bytes(number(&self.entries, at + E::NEXT_OFFSET)?));
            if next < size_of::<E>() + size_of::<Target>() || at + next > self.entries.len() {
                return Err(malformed());
            }
            offsets.push(at);
            at += next;
        }
        Ok(offsets)
    }

    /// The entry that begins at `at`.
    fn entry<E: Entry>(&self, at: usize) -> io::Result<&[u8]> {
        let next = usize::from(u16::from_ne_bytes(number(&self.entries, at + E::NEXT_OFFSET)?));
        self.entries.get(at..at + next).ok_or_else(malformed)
    }

    /// Where in the table the entry at `at` keeps the place it sends packets on to, if it
    /// sends them on within the table: a target without a name, whose number is a place
    /// when it is not negative.
    fn onward<E: Entry>(&self, at: usize) -> io::Result<Option<usize>> {
        let target = at + usize::from(u16::from_ne_bytes(number(&self.entries, at + E::TARGET_OFFSET)?));
        let name: [u8; 29] = number(&self.entries, target + offset_of!(Target, name))?;
        let place = target + size_of::<Target>();
        Ok((name == [0; 29] && i32::from_ne_bytes(number(&self.entries, place)?) >= 0).then_some(place))
    }

    /// Moves every place of the table that `moved` says is behind a change by `by` bytes.
    fn shift<E: Entry>(&mut self, by: isize, moved: impl Fn(usize) -> bool, chain_moved: impl Fn(usize) -> bool) -> io::Result<()> {
        for at in self.offsets::<E>()? {
            if let Some(place) = self.onward::<E>(at)? {
                let to = i32::from_ne_bytes(number(&self.entries, place)?);
                if moved(to as usize) {
                    put(&mut self.entries, place, &(to + by as i32).to_ne_bytes());
                }
            }
        }
        for hook in (0..HOOKS).filter(|hook| self.valid_hooks & (1 << hook) != 0) {
            if chain_moved(self.hook_entry[hook] as usize) {
                self.hook_entry[hook] = self.hook_entry[hook].wrapping_add_signed(by as i32);
            }
            if moved(self.underflow[hook] as usize) {
                self.underflow[hook] = self.underflow[hook].wrapping_add_signed(by as i32);
            }
        }
        Ok(())
    }

    /// Puts `rule` in as the first of the chain for the packets this host sends.
    fn insert<E: Entry>(&mut self, rule: &[u8]) -> io::Result<()> {
        let at = self.hook_entry[OUTPUT] as usize;
        let index = self.offsets::<E>()?.iter().position(|offset| *offset == at).ok_or_else(malformed)?;
        // Nothing leads to the beginning of a chain of the kernel's but the table itself,
        // which goes on leading to the same place, now the new rule.
        self.shift::<E>(rule.len() as isize, |place| place >= at, |place| place > at)?;
        self.entries.splice(at..at, rule.iter().copied());
        self.origins.insert(index, None);
        Ok(())
    }

    /// Takes the entry at `at` out.
    fn remove<E: Entry>(&mut self, at: usize) -> io::Result<()> {
        let size = self.entry::<E>(at)?.len();
        let index = self.offsets::<E>()?.iter().position(|offset| *offset == at).ok_or_else(malformed)?;
        // What led to the entry leads to the one behind it, which comes to the same place.
        self.shift::<E>(-(size as isize), |place| place > at, |place| place > at)?;
        self.entries.drain(at..at + size);
        self.origins.remove(index);
        Ok(())
    }

    /// Where the entries of the chain for the packets this host sends are that are `rule`.
    fn find<E: Entry>(&self, rule: &[u8]) -> io::Result<Vec<usize>> {
        let chain = self.hook_entry[OUTPUT] as usize..self.underflow[OUTPUT] as usize;
        let head = size_of::<E>();
        let mut found = Vec::new();
        for at in self.offsets::<E>()?.into_iter().filter(|at| chain.contains(at)) {
            let entry = self.entry::<E>(at)?;
            // What the kernel keeps in an entry for itself is not compared.
            let same = entry.len() == rule.len()
                && entry[..E::CONDITIONS] == rule[..E::CONDITIONS]
                && entry[E::TARGET_OFFSET..E::TARGET_OFFSET + 2] == rule[E::TARGET_OFFSET..E::TARGET_OFFSET + 2]
                && entry[head..] == rule[head..];
            if same {
                found.push(at);
            }
        }
        Ok(found)
    }

    /// Hands the table to the kernel in place of the one that was read.
    fn write<E: Entry>(&self, socket: &Socket) -> io::Result<()> {
        let set = |option: c_int, buffer: &[u8]| {
            // SAFETY: the buffer is readable for its length.
            match unsafe { libc::setsockopt(socket.as_raw_fd(), E::LEVEL, option, buffer.as_ptr().cast(), buffer.len() as libc::socklen_t) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        let hooks = |hooks: &[u32; HOOKS]| hooks.iter().flat_map(|hook| hook.to_ne_bytes()).collect::<Vec<u8>>();
        // The kernel writes here what the rules of the table it gives up had counted.
        let mut counted = vec![Counters::default(); self.read];
        let head = size_of::<Replace<E>>();
        let mut buffer = vec![0u8; head];
        put(&mut buffer, offset_of!(Replace<E>, name), &name());
        put(&mut buffer, offset_of!(Replace<E>, valid_hooks), &self.valid_hooks.to_ne_bytes());
        put(&mut buffer, offset_of!(Replace<E>, num_entries), &(self.origins.len() as u32).to_ne_bytes());
        put(&mut buffer, offset_of!(Replace<E>, size), &(self.entries.len() as u32).to_ne_bytes());
        put(&mut buffer, offset_of!(Replace<E>, hook_entry), &hooks(&self.hook_entry));
        put(&mut buffer, offset_of!(Replace<E>, underflow), &hooks(&self.underflow));
        put(&mut buffer, offset_of!(Replace<E>, num_counters), &(self.read as u32).to_ne_bytes());
        put(&mut buffer, offset_of!(Replace<E>, counters), &(counted.as_mut_ptr() as usize).to_ne_bytes());
        buffer.extend_from_slice(&self.entries);
        set(SO_SET_REPLACE, &buffer)?;

        // The rules of the new table begin to count at zero, and are given what they had.
        let mut buffer = vec![0u8; size_of::<CountersInfo>()];
        put(&mut buffer, offset_of!(CountersInfo, name), &name());
        put(&mut buffer, offset_of!(CountersInfo, num_counters), &(self.origins.len() as u32).to_ne_bytes());
        for origin in &self.origins {
            let had = origin.map_or(Counters::default(), |index| counted[index]);
            buffer.extend_from_slice(&had.packets.to_ne_bytes());
            buffer.extend_from_slice(&had.bytes.to_ne_bytes());
        }
        set(SO_SET_ADD_COUNTERS, &buffer)
    }
}

/// Makes the rule for `link` and `port` be in the table of a family, once, or not be there.
/// Returns whether the kernel has the table.
fn settle<E: Entry>(link: &str, port: u16, present: bool) -> io::Result<bool> {
    // A name fills an entry's room for it together with its end.
    if link.is_empty() || link.len() >= 16 || link.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{link:?} is not the name of an interface")));
    }
    let socket = match Socket::new(E::DOMAIN, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW))) {
        Ok(socket) => socket,
        // A kernel without the family.
        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => return Ok(false),
        Err(error) => return Err(error),
    };
    let Some(mut table) = Table::read::<E>(&socket)? else {
        return Ok(false);
    };
    let rule = E::rule(link, port);
    let mut there = table.find::<E>(&rule)?;
    if present && there.len() == 1 {
        return Ok(true);
    }
    // From the last, so that the places of the others stay.
    while let Some(at) = there.pop() {
        table.remove::<E>(at)?;
    }
    if present {
        table.insert::<E>(&rule)?;
    }
    if table.origins.len() != table.read || present {
        table.write::<E>(&socket)?;
    }
    Ok(true)
}

/// Holds the lock of the tables until dropped.
fn lock() -> io::Result<File> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_CREAT).mode(0o600).open(LOCK)?;
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// The rules, for as long as they are to be there.
pub(crate) struct Rules {
    link: String,
    port: u16,
}

impl Rules {
    /// Puts the rules in. Fails if the kernel has the table for neither family.
    pub fn install(link: &str, port: u16) -> io::Result<Rules> {
        let _lock = lock()?;
        let v4 = settle::<Entry4>(link, port, true)?;
        let v6 = match settle::<Entry6>(link, port, true) {
            Ok(v6) => v6,
            Err(error) => {
                let _ = settle::<Entry4>(link, port, false);
                return Err(error);
            }
        };
        if !v4 && !v6 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "the kernel hands connections to a listener neither with nftables nor with iptables"));
        }
        Ok(Rules { link: link.to_owned(), port })
    }

    /// Takes out the rules for `link` and `port` that an earlier run left, if it did.
    pub fn clear(link: &str, port: u16) -> io::Result<()> {
        let _lock = lock()?;
        settle::<Entry4>(link, port, false)?;
        settle::<Entry6>(link, port, false)?;
        Ok(())
    }

    pub fn remove(self) -> io::Result<()> {
        Rules::clear(&self.link, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entries_are_laid_out_as_the_kernel_has_them() {
        assert_eq!((size_of::<Info>(), size_of::<Target>()), (84, 32));
        assert_eq!((offset_of!(Entry4, protocol), offset_of!(Entry4, cache)), (80, 84));
        assert_eq!((offset_of!(Entry6, protocol), offset_of!(Entry6, flags), offset_of!(Entry6, cache)), (128, 131, 136));
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!((size_of::<Entry4>(), size_of::<Entry6>()), (112, 168));
            assert_eq!((size_of::<Entries<Entry4>>(), size_of::<Replace<Entry4>>(), size_of::<CountersInfo>()), (40, 96, 40));
            assert_eq!((Entry4::rule("tun0", 7890).len(), Entry6::rule("tun0", 7890).len()), (112 + 56, 168 + 72));
        }
    }

    /// A table as the kernel hands it out: two chains of its own, the second for the packets
    /// this host sends, and one that was made, which a rule of each of the two sends
    /// packets to.
    fn table() -> Table {
        let head = size_of::<Entry4>();
        let standard = head + 40;
        let entry = |to: i32| {
            let mut bytes = vec![0u8; standard];
            put(&mut bytes, Entry4::TARGET_OFFSET, &(head as u16).to_ne_bytes());
            put(&mut bytes, Entry4::NEXT_OFFSET, &(standard as u16).to_ne_bytes());
            put(&mut bytes, head, &40u16.to_ne_bytes());
            put(&mut bytes, head + size_of::<Target>(), &to.to_ne_bytes());
            bytes
        };
        let error = |name: &[u8]| {
            let mut bytes = vec![0u8; head + 64];
            put(&mut bytes, Entry4::TARGET_OFFSET, &(head as u16).to_ne_bytes());
            put(&mut bytes, Entry4::NEXT_OFFSET, &((head + 64) as u16).to_ne_bytes());
            put(&mut bytes, head, &64u16.to_ne_bytes());
            put(&mut bytes, head + 2, b"ERROR");
            put(&mut bytes, head + size_of::<Target>(), name);
            bytes
        };
        let made = (4 * standard + head + 64) as i32;
        // Chain 0: a rule to the made chain, the policy. Chain 3: likewise. Then the made
        // chain: its name, a rule that goes on with the next, a return. Then the end.
        let entries = [entry(made), entry(-2), entry(made), entry(-2), error(b"made"), entry(made + standard as i32), entry(-5), error(b"ERROR")];
        let mut hook_entry = [0u32; HOOKS];
        let mut underflow = [0u32; HOOKS];
        underflow[0] = standard as u32;
        hook_entry[OUTPUT] = 2 * standard as u32;
        underflow[OUTPUT] = 3 * standard as u32;
        Table { valid_hooks: 1 | 1 << OUTPUT, hook_entry, underflow, origins: (0..entries.len()).map(Some).collect(), read: entries.len(), entries: entries.concat() }
    }

    #[test]
    fn a_rule_that_is_put_in_and_taken_out_leaves_the_table_as_it_was() {
        let before = table();
        let rule = Entry4::rule("tun0", 7890);
        let mut table = table();
        assert_eq!(table.find::<Entry4>(&rule).unwrap(), []);
        table.insert::<Entry4>(&rule).unwrap();
        let standard = size_of::<Entry4>() + 40;
        let at = 2 * standard;
        assert_eq!(table.find::<Entry4>(&rule).unwrap(), [at]);
        assert_eq!(table.entries.len(), before.entries.len() + rule.len());
        assert_eq!((table.hook_entry[0], table.underflow[0]), (0, standard as u32));
        assert_eq!((table.hook_entry[OUTPUT] as usize, table.underflow[OUTPUT] as usize), (at, 3 * standard + rule.len()));
        assert_eq!(table.origins, [Some(0), Some(1), None, Some(2), Some(3), Some(4), Some(5), Some(6), Some(7)]);
        // Both rules that lead to the made chain lead to where it is now, and the rule in it
        // that goes on with the next does.
        let offsets = table.offsets::<Entry4>().unwrap();
        let leads = |table: &Table, index: usize| {
            let place = table.onward::<Entry4>(offsets[index]).unwrap().unwrap();
            i32::from_ne_bytes(number(&table.entries, place).unwrap()) as usize
        };
        assert_eq!((leads(&table, 0), leads(&table, 3)), (offsets[6], offsets[6]));
        assert_eq!(leads(&table, 6), offsets[7]);

        table.remove::<Entry4>(at).unwrap();
        assert_eq!(table.entries, before.entries);
        assert_eq!((table.hook_entry, table.underflow, &table.origins), (before.hook_entry, before.underflow, &before.origins));
    }

    #[test]
    fn a_table_that_does_not_hold_together_is_refused() {
        let mut cut = table();
        cut.entries.truncate(cut.entries.len() - 8);
        assert!(cut.offsets::<Entry4>().is_err());
        let mut short = table();
        put(&mut short.entries, Entry4::NEXT_OFFSET, &8u16.to_ne_bytes());
        assert!(short.offsets::<Entry4>().is_err());
        let mut nowhere = table();
        nowhere.hook_entry[OUTPUT] += 4;
        assert!(nowhere.insert::<Entry4>(&Entry4::rule("tun0", 7890)).is_err());
    }

    /// The rules in the tables of this host, which the test changes for a moment.
    #[test]
    #[ignore = "changes the tables of iptables"]
    fn the_rule_is_put_into_the_tables_of_the_host_and_taken_out() {
        let lock = lock().unwrap();
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW))).unwrap();
        let before = Table::read::<Entry4>(&socket).unwrap();
        drop(lock);
        // A kernel built without the tables of iptables, as those of the newer distributions
        // that have nftables alone are, refuses the rules.
        let Some(before) = before else {
            let Err(refused) = Rules::install("hostnet-nowhere", 7890) else {
                panic!("rules installed into tables that the kernel does not have");
            };
            assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{refused}");
            return;
        };
        let rules = Rules::install("hostnet-nowhere", 7890).unwrap();
        // A second time changes nothing.
        drop(Rules::install("hostnet-nowhere", 7890).unwrap());
        let with = Table::read::<Entry4>(&socket).unwrap().unwrap();
        let rule = Entry4::rule("hostnet-nowhere", 7890);
        assert_eq!(with.find::<Entry4>(&rule).unwrap(), [before.hook_entry[OUTPUT] as usize]);
        assert_eq!(with.read, before.read + 1);
        rules.remove().unwrap();
        let after = Table::read::<Entry4>(&socket).unwrap().unwrap();
        assert_eq!((after.entries.len(), after.hook_entry, after.underflow), (before.entries.len(), before.hook_entry, before.underflow));
        assert_eq!(after.find::<Entry4>(&rule).unwrap(), []);
        Rules::clear("hostnet-nowhere", 7890).unwrap();
    }
}
