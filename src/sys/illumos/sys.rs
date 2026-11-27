//! What illumos declares and the `libc` crate does not: the requests about logical
//! interfaces, the messages of STREAMS, and the files a port tells of.

#![allow(non_camel_case_types)]

use libc::{c_char, c_int, c_uint};

pub const LIFNAMSIZ: usize = 32;

/// `struct lifreq`: a request about one logical interface.
#[repr(C)]
pub struct lifreq {
    pub lifr_name: [c_char; LIFNAMSIZ],
    /// The length of the prefix of the address, where a request tells it.
    pub lifr_addrlen: c_int,
    pub lifr_type: c_uint,
    pub lifr_lifru: lifreq_lifru,
}

#[repr(C)]
pub union lifreq_lifru {
    pub lifru_addr: libc::sockaddr_storage,
    pub lifru_index: c_int,
    pub lifru_flags: u64,
    pub lifru_mtu: c_uint,
    space: [u64; 42],
}

/// How many logical interfaces `SIOCGLIFCONF` would list.
#[repr(C)]
pub struct lifnum {
    pub lifn_family: libc::sa_family_t,
    pub lifn_flags: c_int,
    pub lifn_count: c_int,
}

/// Room for `SIOCGLIFCONF` to list logical interfaces in, one `lifreq` each.
#[repr(C)]
pub struct lifconf {
    pub lifc_family: libc::sa_family_t,
    pub lifc_flags: c_int,
    pub lifc_len: c_int,
    pub lifc_buf: *mut lifreq,
}

/// Every logical interface: those that do not send, temporary ones, those of every zone and
/// those under IPMP. Those that are down are listed too.
pub const LIFC_EVERY: c_int = 0x01 | 0x04 | 0x08 | 0x10;

const IOC_IN: u32 = 0x8000_0000;
const IOC_INOUT: u32 = 0xc000_0000;

/// An ioctl request number as `_IOW` and `_IOWR` make it: illumos keeps the low byte of the
/// size.
const fn ioc(direction: u32, group: u8, number: u8, size: usize) -> c_int {
    (direction | ((size as u32 & 0xff) << 16) | ((group as u32) << 8) | number as u32) as c_int
}

const LIFREQ: usize = size_of::<lifreq>();
pub const SIOCLIFREMOVEIF: c_int = ioc(IOC_IN, b'i', 110, LIFREQ);
pub const SIOCLIFADDIF: c_int = ioc(IOC_INOUT, b'i', 111, LIFREQ);
pub const SIOCSLIFADDR: c_int = ioc(IOC_IN, b'i', 112, LIFREQ);
pub const SIOCSLIFDSTADDR: c_int = ioc(IOC_IN, b'i', 114, LIFREQ);
pub const SIOCGLIFDSTADDR: c_int = ioc(IOC_INOUT, b'i', 115, LIFREQ);
pub const SIOCSLIFFLAGS: c_int = ioc(IOC_IN, b'i', 116, LIFREQ);
pub const SIOCGLIFFLAGS: c_int = ioc(IOC_INOUT, b'i', 117, LIFREQ);
pub const SIOCSLIFMTU: c_int = ioc(IOC_IN, b'i', 121, LIFREQ);
pub const SIOCGLIFMTU: c_int = ioc(IOC_INOUT, b'i', 122, LIFREQ);
pub const SIOCGLIFBRDADDR: c_int = ioc(IOC_INOUT, b'i', 123, LIFREQ);
pub const SIOCSLIFBRDADDR: c_int = ioc(IOC_IN, b'i', 124, LIFREQ);
pub const SIOCGLIFNETMASK: c_int = ioc(IOC_INOUT, b'i', 125, LIFREQ);
pub const SIOCSLIFNETMASK: c_int = ioc(IOC_IN, b'i', 126, LIFREQ);
pub const SIOCGLIFNUM: c_int = ioc(IOC_INOUT, b'i', 130, size_of::<lifnum>());
pub const SIOCGLIFINDEX: c_int = ioc(IOC_INOUT, b'i', 133, LIFREQ);
/// Made with `_IOWRN` and a size of 16, which is not that of `struct lifconf`.
pub const SIOCGLIFCONF: c_int = ioc(IOC_INOUT, b'i', 165, 16);
pub const SIOCGLIFHWADDR: c_int = ioc(IOC_INOUT, b'i', 192, LIFREQ);

/// The smallest largest packet IPv6 takes.
pub const MIN_MTU_V6: u32 = 1280;

/// One part of a message of a stream: how much room the buffer has, how much of it is
/// filled, and the buffer.
#[repr(C)]
pub struct strbuf {
    pub maxlen: c_int,
    pub len: c_int,
    pub buf: *mut c_char,
}

/// Puts a module on top of a stream.
pub const I_PUSH: c_int = 0x5302;
/// What `getmsg` returns while a message has more of its data part to be read.
pub const MOREDATA: c_int = 2;

unsafe extern "C" {
    pub fn putmsg(fd: c_int, control: *const strbuf, data: *const strbuf, flags: c_int) -> c_int;
    pub fn getmsg(fd: c_int, control: *mut strbuf, data: *mut strbuf, flags: *mut c_int) -> c_int;
}

/// `file_obj_t`: a file a port is to tell of, with its times as the caller last saw them.
#[repr(C)]
pub struct file_obj {
    pub fo_atime: libc::timespec,
    pub fo_mtime: libc::timespec,
    pub fo_ctime: libc::timespec,
    pub fo_pad: [usize; 3],
    pub fo_name: *mut c_char,
}

/// The file was written to, and its attributes changed.
pub const FILE_MODIFIED: c_int = 0x2;
pub const FILE_ATTRIB: c_int = 0x4;

const _: () = assert!(size_of::<lifnum>() == 12 && size_of::<lifconf>() == 24);
const _: () = assert!(std::mem::offset_of!(lifconf, lifc_buf) == 16);
const _: () = assert!(size_of::<lifreq>() == 376 && std::mem::offset_of!(lifreq, lifr_lifru) == 40);
const _: () = assert!(size_of::<strbuf>() == 16 && size_of::<file_obj>() == 80);
const _: () = assert!(size_of::<libc::sockaddr_in6>() == 32 && size_of::<libc::sockaddr_dl>() == 252);
const _: () = assert!(SIOCGLIFINDEX as u32 == 0xc078_6985 && SIOCGLIFHWADDR as u32 == 0xc078_69c0 && SIOCGLIFCONF as u32 == 0xc010_69a5);
