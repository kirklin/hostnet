//! Asking the IP driver for its tables, over a stream to it, the way `netstat` does.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;

use super::mib::{self, Part, Table};

/// How large the control part of a message of the answer may be.
const HEAD: usize = 256;
use super::sys;

/// The device whose driver is IP and that every user may open.
const DEVICE: &str = "/dev/arp";

/// One `getmsg`, again while a signal interrupts it.
fn get(fd: libc::c_int, control: *mut sys::strbuf, data: *mut sys::strbuf) -> io::Result<libc::c_int> {
    loop {
        let mut flags = 0;
        // SAFETY: each part that is given has a buffer of as many bytes as it says.
        let more = unsafe { sys::getmsg(fd, control, data, &mut flags) };
        if more >= 0 {
            return Ok(more);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// The tables the system hands out for the group `level`: every table for the group of IP,
/// those of the one protocol for the groups of TCP and UDP.
pub(crate) fn tables(level: u32) -> io::Result<Vec<Table>> {
    let stream = OpenOptions::new().read(true).write(true).open(DEVICE)?;
    let fd = stream.as_raw_fd();
    // The modules `netstat` asks through.
    for module in [c"tcp", c"udp", c"icmp"] {
        // SAFETY: the request reads the name of a module, a string with its end.
        if unsafe { libc::ioctl(fd, sys::I_PUSH, module.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut request = mib::request(level);
    let control = sys::strbuf { maxlen: 0, len: request.len() as libc::c_int, buf: request.as_mut_ptr().cast() };
    // SAFETY: the control part is readable for its length, and there is no data part.
    if unsafe { sys::putmsg(fd, &control, std::ptr::null(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let unexpected = || io::Error::new(io::ErrorKind::InvalidData, "the tables of the system came in messages of another shape");
    let mut tables = Vec::new();
    loop {
        let mut head = [0u8; HEAD];
        let mut control = sys::strbuf { maxlen: head.len() as libc::c_int, len: 0, buf: head.as_mut_ptr().cast() };
        let more = get(fd, &mut control, std::ptr::null_mut())?;
        let filled = usize::try_from(control.len).ok().filter(|filled| *filled <= head.len()).ok_or_else(unexpected)?;
        let Part { level, name, length } = mib::part(&head[..filled])?;
        // The message without a data part ends the answer.
        if more == 0 && length == 0 {
            return Ok(tables);
        }
        if more != sys::MOREDATA {
            return Err(unexpected());
        }
        let mut data = vec![0u8; length];
        let mut part = sys::strbuf { maxlen: length as libc::c_int, len: 0, buf: data.as_mut_ptr().cast() };
        if get(fd, std::ptr::null_mut(), &mut part)? != 0 {
            return Err(unexpected());
        }
        data.truncate(usize::try_from(part.len).map_err(|_| unexpected())?);
        tables.push(Table { level, name, data });
    }
}
