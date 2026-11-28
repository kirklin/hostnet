//! The resolvers of a system that keeps them in `/etc/resolv.conf`.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use resolv_conf::{Config, ScopedIp};

use crate::resolvers::Resolvers;
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
use crate::resolvers::{Setting, Undo};

/// Where the system keeps its resolvers.
pub(crate) const FILE: &str = "/etc/resolv.conf";
/// Where systemd-resolved keeps the resolvers it asks, when the system's file names
/// systemd-resolved itself.
pub(crate) const UPSTREAM: &str = "/run/systemd/resolve/resolv.conf";
/// The address systemd-resolved answers on.
const STUB: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));

/// The resolvers a file names, or none if there is no such file.
fn read(path: &Path) -> io::Result<Option<Resolvers>> {
    let text = match fs::read(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let config = Config::parse(&text).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {error}", path.display())))?;
    let servers = config
        .nameservers
        .iter()
        .map(|server| match server {
            ScopedIp::V4(ip) => IpAddr::V4(*ip),
            ScopedIp::V6(ip, _) => IpAddr::V6(*ip),
        })
        .collect();
    let search = config.get_search().cloned().or_else(|| config.get_domain().map(|domain| vec![domain.clone()])).unwrap_or_default();
    Ok(Some(Resolvers { link: None, servers, search, domains: Vec::new() }))
}

// Android has no such file, and OpenBSD keeps its file itself: neither is given resolvers by
// a file written in the place of the system's.

/// Where the file that was there is kept while resolvers that were set are in its place.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
const KEPT: &str = "/etc/resolv.conf.hostnet-kept";
/// What stands for a file that was not there.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
const ABSENT: &str = "/etc/resolv.conf.hostnet-absent";
/// Where a new file is written before it takes the place.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
const NEW: &str = "/etc/resolv.conf.hostnet-new";

/// Whether a file can be neither linked nor replaced: the system mounted it into its place,
/// as it does in a container.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
fn mounted(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EBUSY | libc::EXDEV))
}

/// Puts the file back that was there before resolvers were set, if they were.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
fn restore() -> io::Result<()> {
    match fs::rename(KEPT, FILE) {
        // Where the two names are still one file, nothing is moved and both names stay.
        Ok(()) => {
            return match fs::remove_file(KEPT) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            };
        }
        Err(error) if mounted(&error) => {
            fs::write(FILE, fs::read(KEPT)?)?;
            return fs::remove_file(KEPT);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match fs::remove_file(ABSENT) {
        // There was no file, and there is none again.
        Ok(()) => match fs::remove_file(FILE) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// The file that names the resolvers of a setting.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
fn text(setting: &Setting) -> String {
    use std::fmt::Write;
    let mut text = String::from("# Written by hostnet, which keeps the file that was here beside this one.\n");
    for server in &setting.servers {
        writeln!(text, "nameserver {server}").expect("writing to a string");
    }
    if !setting.search.is_empty() {
        writeln!(text, "search {}", setting.search.join(" ")).expect("writing to a string");
    }
    text
}

/// Has the host ask the resolvers of `setting`, by a file of its own in the place of the
/// system's, which is kept beside it and put back by what is returned. The new file takes
/// the place in one step, so that nobody reads half a file or none.
#[cfg(not(any(target_os = "android", target_os = "openbsd")))]
pub(crate) fn set(link: Option<u32>, setting: &Setting) -> io::Result<Undo> {
    if link.is_some() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "the file of this system keeps the resolvers of the host as a whole, and none for an interface"));
    }
    if !setting.domains.is_empty() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "the resolvers in the file of this system are asked every name"));
    }
    // What a run that ended without putting the file back left behind.
    restore()?;
    #[cfg(target_os = "linux")]
    if read(Path::new(FILE))?.is_some_and(|named| named.servers == [STUB]) {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "the host asks systemd-resolved, which keeps resolvers for each interface and none for the host"));
    }
    match fs::hard_link(FILE, KEPT) {
        Ok(()) => {}
        Err(error) if mounted(&error) => drop(fs::copy(FILE, KEPT)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::write(ABSENT, b"")?,
        Err(error) => return Err(error),
    }
    let text = text(setting);
    let written = fs::write(NEW, &text).and_then(|()| match fs::rename(NEW, FILE) {
        Err(error) if mounted(&error) => fs::write(FILE, &text).and_then(|()| fs::remove_file(NEW)),
        moved => moved,
    });
    if let Err(error) = written {
        let _ = fs::remove_file(NEW);
        let _ = restore();
        return Err(error);
    }
    Ok(Box::new(restore))
}

/// Whether the system's file names systemd-resolved, which the host then asks.
#[cfg(all(target_os = "linux", feature = "resolved"))]
pub(crate) fn names_stub() -> io::Result<bool> {
    Ok(read(Path::new(FILE))?.is_some_and(|named| named.servers == [STUB]))
}

/// The resolvers of the host: what the system's file names, or what the resolver it names
/// asks in turn.
pub(crate) fn list() -> io::Result<Vec<Resolvers>> {
    let Some(named) = read(Path::new(FILE))? else {
        return Ok(Vec::new());
    };
    if named.servers == [STUB]
        && let Some(asked) = read(Path::new(UPSTREAM))?
    {
        return Ok(vec![asked]);
    }
    Ok(vec![named])
}
