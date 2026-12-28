# Modified dependencies

These crates come from crates.io and are changed for WSOS. Each keeps its own
license. `tools/test-vendor.sh` runs their tests and ours; `image.lock` holds a
checksum of every tree.

| Crate | Version | License | What is changed |
| --- | --- | --- | --- |
| `bootloader` | 0.11.17 | MIT OR Apache-2.0 | All BIOS stages are built from this copy. Stage 4 has its own stack; the random offset of a memory region no longer overlaps the next one. The UEFI loader verifies and measures the kernel, ramdisk and `boot.json` |
| `smoltcp` | 0.14.0 | 0BSD | ARP from a gateway outside the subnet, own initial sequence numbers, a socket index, SYN cookies, loss recovery (SACK, also as a round-trip sample, CUBIC, HyStart++), growing buffers, path MTU, segmentation offload for IPv4 and IPv6, several interfaces over one socket set, stricter ICMP, unused bytes of ICMP errors sent as zeros, neighbour and SLAAC handling, neighbour requests to silent addresses that do not hold up a router or another program, flag M of router advertisements, a gate that decides by the sender whether a SYN may take a listening socket, a UDP datagram the kernel puts into a socket itself, a probe to the peer of a connection given up in silence, a challenge ACK to a SYN on a connection in use, a reset told apart from the end of the stream, a quick retry of a SYN on a lossless path, a receive window that a FIN at its edge leaves empty, addresses from RA and DHCP that no machine can have ignored instead of asserted, UDP that does not walk the TCP sockets, a fuzzer |
| `sunset`, `sunset-async` | 0.6.0 | 0BSD | The server closes a channel with an exit code, a client EOF does not cut the output, larger channel windows, a neutral version string, the host key and login decision outside the protocol process, login with FIDO2 keys, fuzzers |
| `virtio-drivers` | 0.13.0 | MIT | Checksum and segmentation offload, merged receive buffers, link state, reset and reinitialization in the same DMA memory, a full check of completion ids and lengths, bounds for the PCI capabilities, BARs and notification registers a device names, bounded waits for a reset, the configuration and the answer of the entropy device, fewer notifications with `EVENT_IDX`, device interrupts can be switched off with it, and per direction, rings of the size that a legacy PCI device sets |
| `picoserve` | 0.21.0 | MIT | Strict request parsing: `Content-Length` with digits only and no conflicting repeats, `Transfer-Encoding` and NUL in headers are refused, answers do not name the implementation |
