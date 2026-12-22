# Network

`kernel/rust/src/net/` has the drivers and the protocols, and
`kernel/rust/src/syscall/sockets.rs` the sockets of programs.

- `virtio.rs`, `kernel.rs`: the emulator's network card (virtio, through its I/O
  ports). The target PC does not have it; it is there for the tests.
- `packet.rs`: how Ethernet, ARP, IPv4, UDP and ICMP packets are laid out.
- `dhcp.rs`: asks the network's server for an address, and renews it.
- `stack.rs`: hardware addresses of neighbors, answers to pings, and datagrams.

## Settings

The kernel gets its address, router and name servers with DHCP. Programs find the
name servers in `/proc/net/pnp`, in the format of Linux; that file can be copied
to `/etc/resolv.conf`. It is empty until there is an address. Nothing else in
`/proc/net` exists.

## UDP

`AF_INET` sockets of the type `SOCK_DGRAM` work, also inside this computer
(`127.0.0.0/8` and the own address). A socket without a port gets a random one.
When the other end answers that nobody receives there, the next call on a
connected socket fails with `ECONNREFUSED`.

A datagram has at most 1472 bytes on the network, because packets are neither
split nor put together; longer ones fail with `EMSGSIZE`. A socket holds 16 KiB,
and what does not fit is dropped, as on Linux.

## Latency

Sending copies the data once, from the program into the memory of the card, and
tells the card before the call returns. Only the first datagram to an unknown
neighbor waits, for the answer that tells the neighbor's hardware address.
Nothing is collected or delayed to save work.

What arrives is found the way input is: whenever the kernel chooses which program
runs next, and all the time while none can run. When nothing has arrived, this
reads one word of memory and compares one time. The card does not interrupt. The
card is reached through I/O ports and its memory is in the kernel's image, so page
tables are not switched. No times were measured.

## Missing

TCP, IPv6, the network card of the target PC (`10ec:8168`), `recvmmsg`, telling
programs about the network card (`/sys/class/net`, `ioctl` and route sockets),
settings by hand, and raw sockets.
