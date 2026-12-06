use crate::error::{Result, RustyError};
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_REPLACE: u16 = 0x0100;

const NLMSG_ERROR: u16 = 2;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_OIF: u16 = 4;

const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

const IFF_UP: u32 = 0x1;

#[repr(C)]
#[derive(Clone, Copy)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfInfoMsg {
    ifi_family: u8,
    _pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfAddrMsg {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtAttr {
    rta_len: u16,
    rta_type: u16,
}

/// Minimal pure-Rust rtnetlink client so namespace networking requires ZERO external tools (`ip`).
pub struct NetlinkSocket {
    fd: OwnedFd,
    seq: u32,
}

impl NetlinkSocket {
    pub fn open() -> Result<Self> {
        // SAFETY: standard Linux AF_NETLINK socket creation.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(RustyError::Namespace(format!(
                "socket(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw` is a newly created valid fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: `sockaddr_nl` is a POD C struct where all-zeroes is a valid initial state.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: binding our newly created netlink socket to kernel PID 0.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(RustyError::Namespace(format!(
                "bind(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(Self { fd, seq: 1 })
    }

    pub fn bring_up_link(&mut self, ifindex: u32, mtu: Option<u32>) -> Result<()> {
        let mut buf = Vec::with_capacity(128);
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_NEWLINK,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
            nlmsg_seq: self.next_seq(),
            nlmsg_pid: 0,
        };
        let info = IfInfoMsg {
            ifi_family: libc::AF_UNSPEC as u8,
            _pad: 0,
            ifi_type: 0,
            ifi_index: ifindex as i32,
            ifi_flags: IFF_UP,
            ifi_change: IFF_UP,
        };
        push_struct(&mut buf, &hdr);
        push_struct(&mut buf, &info);
        if let Some(m) = mtu {
            push_rta(&mut buf, IFLA_MTU, &m.to_ne_bytes());
        }
        finalize_len(&mut buf);
        self.send_and_ack(&buf, false)
    }

    pub fn add_ipv4_addr(&mut self, ifindex: u32, ip: Ipv4Addr, prefix_len: u8) -> Result<()> {
        let mut buf = Vec::with_capacity(128);
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_NEWADDR,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            nlmsg_seq: self.next_seq(),
            nlmsg_pid: 0,
        };
        let ifa = IfAddrMsg {
            ifa_family: libc::AF_INET as u8,
            ifa_prefixlen: prefix_len,
            ifa_flags: 0,
            ifa_scope: RT_SCOPE_UNIVERSE,
            ifa_index: ifindex,
        };
        push_struct(&mut buf, &hdr);
        push_struct(&mut buf, &ifa);
        let octets = ip.octets();
        push_rta(&mut buf, IFA_LOCAL, &octets);
        push_rta(&mut buf, IFA_ADDRESS, &octets);
        finalize_len(&mut buf);
        self.send_and_ack(&buf, true)
    }

    pub fn add_ipv6_addr(&mut self, ifindex: u32, ip: Ipv6Addr, prefix_len: u8) -> Result<()> {
        let mut buf = Vec::with_capacity(128);
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_NEWADDR,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            nlmsg_seq: self.next_seq(),
            nlmsg_pid: 0,
        };
        let ifa = IfAddrMsg {
            ifa_family: libc::AF_INET6 as u8,
            ifa_prefixlen: prefix_len,
            ifa_flags: 0,
            ifa_scope: RT_SCOPE_UNIVERSE,
            ifa_index: ifindex,
        };
        push_struct(&mut buf, &hdr);
        push_struct(&mut buf, &ifa);
        let octets = ip.octets();
        push_rta(&mut buf, IFA_LOCAL, &octets);
        push_rta(&mut buf, IFA_ADDRESS, &octets);
        finalize_len(&mut buf);
        self.send_and_ack(&buf, true)
    }

    pub fn add_default_route_v4(&mut self, ifindex: u32) -> Result<()> {
        self.add_default_route(libc::AF_INET as u8, ifindex)
    }

    pub fn add_default_route_v6(&mut self, ifindex: u32) -> Result<()> {
        self.add_default_route(libc::AF_INET6 as u8, ifindex)
    }

    fn add_default_route(&mut self, family: u8, ifindex: u32) -> Result<()> {
        let mut buf = Vec::with_capacity(128);
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_NEWROUTE,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            nlmsg_seq: self.next_seq(),
            nlmsg_pid: 0,
        };
        let rt = RtMsg {
            rtm_family: family,
            rtm_dst_len: 0,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: RT_TABLE_MAIN,
            rtm_protocol: RTPROT_BOOT,
            rtm_scope: RT_SCOPE_UNIVERSE,
            rtm_type: RTN_UNICAST,
            rtm_flags: 0,
        };
        push_struct(&mut buf, &hdr);
        push_struct(&mut buf, &rt);
        push_rta(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
        finalize_len(&mut buf);
        self.send_and_ack(&buf, true)
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn send_and_ack(&self, msg: &[u8], ignore_eexist: bool) -> Result<()> {
        if msg.len() < mem::size_of::<NlMsgHdr>() {
            return Err(RustyError::Namespace(
                "netlink request shorter than header".to_string(),
            ));
        }
        let expected_seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);

        loop {
            // SAFETY: sending a valid netlink message buffer on our open netlink fd.
            let sent =
                unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(RustyError::Namespace(format!("netlink send failed: {err}")));
            }
            break;
        }

        let mut resp = [0u8; 4096];
        let n = loop {
            // SAFETY: receiving netlink ack into stack buffer.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), resp.as_mut_ptr().cast(), resp.len(), 0) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(RustyError::Namespace(format!("netlink recv failed: {err}")));
            }
            break n as usize;
        };
        if n < mem::size_of::<NlMsgHdr>() + 4 {
            return Err(RustyError::Namespace(
                "truncated netlink ack response".to_string(),
            ));
        }

        let resp_seq = u32::from_ne_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if resp_seq != expected_seq {
            return Err(RustyError::Namespace(format!(
                "netlink ack sequence mismatch: expected {expected_seq}, got {resp_seq}"
            )));
        }

        let msg_type = u16::from_ne_bytes([resp[4], resp[5]]);
        if msg_type == NLMSG_ERROR {
            let err_code = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
            if err_code == 0 || (ignore_eexist && err_code == -libc::EEXIST) {
                return Ok(());
            }
            let os_err = std::io::Error::from_raw_os_error(-err_code);
            return Err(RustyError::Namespace(format!(
                "netlink operation rejected: {os_err} (errno={})",
                -err_code
            )));
        }
        Ok(())
    }
}

fn push_struct<T: Copy>(buf: &mut Vec<u8>, val: &T) {
    // SAFETY: `T` is a plain `#[repr(C)]` POD struct with no uninitialized padding read across ABI.
    let bytes =
        unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), mem::size_of::<T>()) };
    buf.extend_from_slice(bytes);
    align4(buf);
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta = RtAttr {
        rta_len: (mem::size_of::<RtAttr>() + payload.len()) as u16,
        rta_type,
    };
    push_struct(buf, &rta);
    buf.extend_from_slice(payload);
    align4(buf);
}

fn align4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn finalize_len(buf: &mut [u8]) {
    let len = (buf.len() as u32).to_ne_bytes();
    buf[0..4].copy_from_slice(&len);
}
