//! Network stack for Ferrite: Ethernet, ARP, IPv4, ICMP echo, UDP, TCP, a DHCP client and a DNS
//! stub resolver (see docs/ROADMAP.md, M12 and M17).
//!
//! The crate is `no_std`, allocation-free and `forbid(unsafe_code)`. It does no I/O and reads no
//! clock: the caller feeds received frames and the current time in milliseconds to [`Stack`] and
//! sends whatever frames the stack hands back. Every parser is strict: a packet that is malformed,
//! truncated, inconsistent or uses a feature this stack does not implement is rejected with a specific
//! [`Error`], never guessed at. TCP and UDP packets in fragments are put together ([`reassembly`]);
//! other fragments are rejected too.
#![no_std]
#![forbid(unsafe_code)]

pub mod arp;
pub mod checksum;
pub mod curl_opts;
pub mod dhcp;
pub mod dns;
pub mod eth;
pub mod hex;
pub mod http;
pub mod icmp;
pub mod ipv4;
pub mod ntp;
pub mod printable;
pub mod reassembly;
pub mod rng;
pub mod sack;
pub mod stack;
pub mod tcp;
pub mod tcp_wire;
pub mod udp;
pub mod udp_sock;
pub mod virtio_net;
pub mod wget_opts;

pub use stack::{Event, Stack};

/// Ethernet (MAC) address.
pub type Mac = [u8; 6];
/// IPv4 address in network order.
pub type Ipv4 = [u8; 4];

pub const MAC_BROADCAST: Mac = [0xff; 6];
pub const IP_ANY: Ipv4 = [0; 4];
pub const IP_BROADCAST: Ipv4 = [255; 4];

/// Who a socket or a name lookup is charged to: the process that asked for it. What the limits are is
/// up to the part of the stack that applies them ([`tcp::Config`], [`dns::Queries`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Owner {
    pub process: u32,
    pub job: u32,
    /// A system process: may also take what is reserved for those.
    pub system: bool,
}

/// Everything that can go wrong parsing, building or sending a packet. One flat enum so that the
/// boot log and the tests can name the exact reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The packet is shorter than its header or than the length it claims.
    Truncated,
    /// A length field is inconsistent with the data (or with the minimum for its type).
    BadLength,
    /// The IP version is not 4.
    BadVersion,
    /// The IPv4 header length is below 20 bytes.
    BadHeaderLen,
    /// The IPv4 header carries options; this stack does not implement any.
    Options,
    /// A checksum does not verify.
    BadChecksum,
    /// The IPv4 packet is a fragment (more-fragments flag or non-zero offset) where only a whole one is
    /// accepted.
    Fragmented,
    /// A fragment overlaps one that is there already, or contradicts the length of the packet.
    Overlap,
    /// A reserved bit or field holds a value the standard forbids.
    BadField,
    /// An address is not allowed in this position (multicast source, zero port, ...).
    BadAddress,
    /// TTL of zero on receive.
    TtlExpired,
    /// A valid packet of a kind this stack does not handle (VLAN, IPv6, other ICMP types, ...).
    Unsupported,
    /// The frame is not addressed to this host.
    NotForUs,
    /// The output buffer is too small.
    NoSpace,
    /// A message is well-formed at the outer layer but its contents violate the protocol.
    Malformed,
    /// A DHCP option is repeated, overloaded or has the wrong length.
    BadOption,
    /// The DHCP lease offered is unusable (zero address, bad mask, zero lease time, ...).
    BadLease,
    /// A DNS name is empty, has an empty or over-long label, or non-hostname characters.
    BadName,
    /// DNS answer says the name does not exist.
    NxDomain,
    /// DNS server failed (SERVFAIL, REFUSED, ...); the code is the RCODE.
    ServerFailure(u8),
    /// DNS answer was truncated (TC bit); no TCP fallback exists.
    DnsTruncated,
    /// DNS answer is valid but holds no IPv4 address for the name.
    NoAddress,
    /// The operation needs an address, gateway or DNS server that has not been configured (yet).
    NotConfigured,
    /// The destination is outside the subnet and there is no gateway.
    NoRoute,
    /// The hardware address of the next hop is not known yet; an ARP request was queued.
    NeedArp,
    /// ARP resolution gave up after its retries.
    ArpFailed,
    /// ARP cache is full of unresolved entries.
    CacheFull,
    /// Another request of this kind is already outstanding.
    Busy,
    /// No answer arrived in time.
    Timeout,
    /// Nothing to do yet (no data, no pending connection, buffer full); try again later.
    WouldBlock,
    /// The peer reset the connection.
    ConnReset,
    /// The peer refused the connection (RST in answer to our SYN).
    ConnRefused,
    /// The socket is not connected.
    NotConnected,
    /// The local address and port are in use.
    AddrInUse,
    /// Every socket of the bounded table is in use.
    TooManySockets,
    /// The process, or its job, has as many sockets as it may.
    SocketQuota,
    /// The datagram is longer than one can be, or than there is room for.
    TooLong,
    /// The socket handle is stale or was never valid.
    BadSocket,
    /// The write side of the connection is closed.
    Closed,
    /// The operation is not allowed in the socket's current state.
    InvalidState,
    /// No entropy source is available, so sockets cannot be used (initial sequence numbers and ports
    /// would be guessable).
    NoEntropy,
}
