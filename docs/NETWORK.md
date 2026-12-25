# Network

`kernel/rust/src/net/` has the drivers and the protocols, and
`kernel/rust/src/syscall/sockets.rs` the sockets of programs.

- `realtek.rs`: the network card of the target PC (`10ec:8168`), and its predecessor
  RTL8139C+ (`10ec:8139`), which QEMU has.
- `virtio.rs`: the emulator's network card. The target PC does not have it; it is
  there for the tests.
- `kernel.rs`, `ports.rs`: the memory of the card, access to its I/O ports, and
  the connection to the rest of the kernel.
- `packet.rs`: how Ethernet, ARP, IPv4, UDP and ICMP packets are laid out.
- `dhcp.rs`: asks the network's server for an address, and renews it.
- `groups.rs`: groups of receivers, and what the network is told about them.
- `stack.rs`: hardware addresses of neighbors, answers to pings, and sending and
  receiving datagrams and segments.
- `tcp.rs`, `tcp/table.rs`: one TCP connection, and all of them with their ports.
  `bytes.rs` and `memory.rs` hold the data that waits.

## The target PC's card

QEMU does not have this card. Its predecessor passes frames through the same kind
of rings and has the same registers for that, so `make debian-test` uses it and
tests that part. `make busybox-test` uses virtio. What the newer card needs in
addition (`stop` and `prepare` in `realtek.rs`) was tested against a model of
the registers. The target PC's card has started with it; whether data passes there **has not been tried**.

These steps take the card from the firmware, turn off saving power on the bus,
and set the sizes of its buffers. The registers are not documented by the maker;
their places and values are known from Linux. The driver does not load firmware
into the card or tune the analog part, and it keeps the speed that the PC's
firmware has agreed on with the other end of the cable.

## Settings

The kernel gets its address, router and name servers with DHCP. Programs find the
name servers in `/proc/net/pnp`, in the format of Linux; `/etc/resolv.conf` can
be a link to that file. It is empty until there is an address.

`/proc/net/tcp`, `udp` and `unix` list the sockets of the caller's network in the columns
of Linux (`kernel/rust/src/syscall/sockets/lists.rs`), so `netstat` and `lsof` work. The
number of a socket is also its inode for `fstat`, and in the links of `/proc/PID/fd`. The
timers of connections and the addresses in the kernel are zero. Each read looks through
all sockets, and nothing else gets slower. Nothing else in `/proc/net` exists yet;
[SYS.md](SYS.md) has the rest of `/proc`.

## What programs can learn

`kernel/rust/src/syscall/route.rs` tells programs about the interfaces `lo` and
`eth0`, over sockets of the family `NETLINK_ROUTE` and with `ioctl` (`SIOCGIFCONF`,
`SIOCGIFADDR` and others). They can list interfaces, IPv4 addresses and routes, ask
for one interface, and ask for the way to one address. A list comes with its end in
one message.

Programs that listen to the groups for interfaces, IPv4 addresses or routes are told
when the address comes, goes or changes. The kernel does not watch the cable:
`eth0` counts as connected while it has an address. Nobody can change the
settings; the attempt fails with `EPERM`, or `EOPNOTSUPP` for root. A request has
at most 1024 bytes.

## UDP

`AF_INET` sockets of the type `SOCK_DGRAM` work, also inside this computer
(`127.0.0.0/8` and the own address). A socket without a port gets a random one.
When the other end answers that nobody receives there, the next call on a
connected socket fails with `ECONNREFUSED`.

A datagram has at most 1472 bytes on the network, because packets are neither
split nor put together; longer ones fail with `EMSGSIZE`. A socket holds 16 KiB,
and what does not fit is dropped, as on Linux.

## TCP

`AF_INET` sockets of the type `SOCK_STREAM` can call and be called, also inside
this computer. Up to 256 sockets of all kinds and 256 connections exist at once.

- Each direction of a connection holds up to 252 KiB, in memory that is taken when
  data waits and given back afterwards.
- What was lost is sent again after three repeated answers, or after a time that
  follows the measured way there and back (at least 200 ms). Segments that arrive
  early are kept. The amount on the way grows and shrinks as in RFC 5681.
- An unanswered call fails with `ETIMEDOUT` after about two minutes, an open
  connection after 12 unanswered repetitions.
- A closed socket still sends what was written. `SO_LINGER` with a time of zero,
  or data that nobody read, resets the connection instead.
- `TCP_NODELAY` is always on. `SO_KEEPALIVE` and its times do nothing.

Some options change nothing here, but programs read back what they have set, and an accepted
connection has those of its listener: `SO_KEEPALIVE`, `SO_PRIORITY`, `IP_TOS`,
`IP_MTU_DISCOVER`, `IP_RECVERR`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL` and `TCP_KEEPCNT`. `IP_TTL` is
always 64.

A program in its own network ([PROGRAMS.md](PROGRAMS.md)) reaches nothing, not even
its own sockets.

Not supported: selective confirmations, time stamps, urgent data, `MSG_WAITALL`,
`TCP_INFO`, and `SO_LINGER` that waits.

## Sharing a port

An `EADDRINUSE` comes only from a port that another open socket has, never from an old
connection. Two sockets can have the same port and address when both have said so before:

- With `SO_REUSEPORT`, if both belong to the same user. New connections and datagrams are
  spread over the sockets by the address and port of the sender, so each sender reaches the
  same socket as long as there are as many.
- With `SO_REUSEADDR`, any two UDP sockets. The last one that took the port gets what is for
  one receiver, and all of them get what is for everyone in the network. For TCP, only one of them can listen.

A socket that has taken just the address of a datagram or call comes before those that
receive at every address, and a UDP socket that talks to the sender only comes first.

## Groups of receivers

UDP sockets can join IPv4 groups (multicast) with `IP_ADD_MEMBERSHIP`, at the card or inside this
computer (`lo`), and leave them with `IP_DROP_MEMBERSHIP` or when they are closed. Programs find
devices in the network this way. `IP_MULTICAST_IF`, `IP_MULTICAST_TTL`, `IP_MULTICAST_LOOP` and
`IP_MULTICAST_ALL` work as on Linux. At most 64 memberships exist at once.

`groups.rs` tells routers and switches about the groups (IGMP version 2) when the first socket
joins and the last one leaves, and when a router asks. It answers at once, without the usual
random delay. The card lets frames for groups in only while there is a group. Then it lets in those
for all groups, and the kernel drops the others after a look at their address.

Joining only for some senders, `MCAST_JOIN_GROUP` and `IP_PKTINFO` are missing.

## Latency

To find the receiver of a datagram, the kernel looks at all sockets once, and once more if they
share the port with `SO_REUSEPORT`. For a new connection it looks at the connections that exist
two to four times. Data on open connections does not take longer.

`SO_RCVTIMEO` and `SO_SNDTIMEO` limit how long a call waits, also on Unix sockets.
`sendfile` to a socket copies each piece of the file once more than the socket does by
itself, in the kernel's memory, but switches to the program only at the end.

Sending copies the data once, from the program into the memory of the card, and
tells the card before the call returns. Only the first datagram to an unknown
neighbor waits, for the answer that tells the neighbor's hardware address.
Nothing is collected or delayed to save work. TCP data is copied twice, because it
is kept until the other side has confirmed it. Small pieces are sent at once, even
when earlier ones are not confirmed yet (no Nagle algorithm), and arrived data is
confirmed after all segments that wait in the card were read, without a timer.
Segments inside this computer arrive before the system call returns.

What arrives is found the way input is: whenever the kernel chooses which program
runs next, and all the time while none can run. When nothing has arrived, this
reads one word of memory, compares one time, and compares the address with the one
that programs were told. The card does not interrupt. The
card is reached through I/O ports and its memory is in the kernel's image, so page
tables are not switched. Telling a card about a frame through a port makes the
processor wait for the bus. Registers in memory would avoid that, but programs' page
tables do not map them. The Realtek card can miss that it was told; then the frame
waits 0.1 ms until it is told again. In QEMU without hardware support, one byte to another
program and back takes about 0.6 ms over TCP and 0.5 ms over a Unix socket. On the
target PC nothing was measured.

## Missing

IPv6, `recvmmsg`, `/sys/class/net`, `/proc/net/dev` and `/proc/net/route`,
neighbors over route sockets, the state of the cable,
settings by hand, and raw sockets.
