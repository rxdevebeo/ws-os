# Network

## Addresses of the machine

By default IPv4 comes from DHCP and IPv6 from router advertisements or DHCPv6:
nothing to configure on most clouds. A static address:

```toml
dhcp = false
ipv4_address = "203.0.113.10/24"
ipv4_gateway = "203.0.113.1"
ipv6_address = "2001:db8::10/64"
ipv6_gateway = "fe80::1"
dns = ["9.9.9.9", "2620:fe::fe"]
```

- The gateway may be outside the network of the address, as at Hetzner.
- Floating and failover addresses: `ipv4_extra`, `ipv6_extra`, up to four each.
- One manifest for many servers: put these keys into the image secret `net/ipv4`
  of each server; it wins over the manifest.
- Time comes from `ntp`, or from the cloud, DHCP or `pool.ntp.org`. The first answer
  that is more than about 17 minutes away from the hardware clock is believed only if
  two servers agree. One server is enough when `ntp` names it or it belongs to the
  cloud, but not when DHCP names it.
- The largest packet (MTU) follows the network card. A virtio card is used with 1500
  bytes, or less if it advises a value from 1280, as in networks with tunnels. An MTU
  in the answer of DHCP is not used.

`ssh HOST net` shows what the machine uses.

## Who can connect to the machine

Open from outside are only the ports of the gateway (80 and 443, or `port` of
programs without domains) and SSH. `listen` ports are for programs of the same
machine. Programs cannot serve UDP: only datagrams to ports from 49152, where the
answers to their own requests come, are let in. Such a socket can get a datagram from
any address, so check who sent it.

```toml
ssh_allow = ["203.0.113.0/24", "2001:db8:1::/48"]
```

Addresses outside the list get no answer at all. `allow` does the same for a port
of a program, and for a site in [`[server.*]`](WEB.md#domains) it answers with a
refusal.

Change the lists without a release:

```bash
ssh HOST allow ssh add 198.51.100.0/24
```

```bash
ssh HOST rules confirm
```

A change to SSH access must be confirmed from a new session within 10 minutes,
otherwise it is undone: you cannot lock yourself out.

## Outbound rules

A program connects only where `outbound` allows:

| Rule | Meaning |
| --- | --- |
| `"127.0.0.1:6379"` | A program of this machine |
| `"dns"` | Ask DNS, only for names in the rules of this program |
| `"api.example.com:443"` | Addresses that DNS gave for this name; needs `"dns"` |
| `"192.0.2.10:5432"`, `"192.0.2.0/24:5432"`, `"[2001:db8::/32]:443"` | An address or a network |
| `"*:443"`, `"0.0.0.0/0:443"` | Any public address at this port |
| `"dns:*"` | Ask DNS for any name |
| `"10.0.0.5:5432@private"` | In a private network |

- A refused connection gives "permission denied" (`EACCES`) at once, and the log
  names the address.
- Broad rules never lead to loopback, link-local addresses or the metadata service
  of the cloud. Those need an exact rule.
- Broad rules do not lead to private addresses either: `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`. Name the address,
  its network or its DNS name: `"10.0.0.5:5432"`, `"10.0.0.0/8:5432"`,
  `"db.internal.example:5432"`.
- A rule for a network does not include the broadcast address of a subnet of the
  machine.
- `"*:443"` together with `"dns:*"` lets a captured program send data anywhere.
  Use names, or the [outbound gateway](technical/EGRESS.md) for addresses that
  users enter.
- Behind one address of a CDN there are other sites too: a rule by name is narrow,
  not perfect.

Limits: `outbound_conns` (at once), `outbound_conns_min` (new per minute),
`outbound_conns_to` (for one rule), `outbound_kib_s` (traffic).

Check a rule as the program would use it:

```bash
ssh HOST connect app api.example.com:443
```

From the console rules can only be narrowed: `ssh HOST outbound app del
api.example.com:443`. A new address needs a release, so that a stolen console key
does not open the way out for a captured program.

## Private networks

```toml
[network.private]
ipv4_address = "10.0.0.2/24"

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
outbound = ["10.0.0.5:5432@private"]
```

- The second network card is taken; with several set `mac`. Up to three private
  networks.
- There is no DHCP there: the address is always set. Where the provider gives a
  `/32`, add `ipv4_gateway` and `routes`.
- Rules name the network after `@`. Without it a rule works only in the main
  network, and `"*:443"` does not lead into the private one.
- If the card has no link, connections fail at once and never go out through the
  public network. Open connections are closed after 5 seconds without a link. A link
  that comes back for less than 2 seconds does not restart this count.
- To close the console from the internet: `ssh_allow = ["10.0.0.0/16"]`.

## An external database

```toml
[network.private]
ipv4_address = "10.0.0.2/24"

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
outbound = ["10.0.0.5:5432@private"]
outbound_conns_to = ["10.0.0.5:5432@private=20"]
secrets = ["database_url"]
```

- `outbound_conns_to` counts all instances, and on a deployment the old and the new
  ones together. Keep it below the limit of the database.
- Use a pool. A connection for every request runs out of ports and time.
- Set the timeouts of the driver: for connecting (the system gives up after 75 s)
  and for a query. The kernel notices a silent partner after about 2 minutes.
- About 40 connections of one process fit into the default kernel memory; for a
  bigger pool raise `kernel_heap_kib`. Programs without a port have less.
- Outside a private network use TLS in the driver.
- A rollback of a release does not roll back an external database: see
  [migrations](DEPLOY.md#migrations).

PostgreSQL, MariaDB, RabbitMQ and Kafka have been tested as external servers. For
queues:

- turn on heartbeats of the protocol: a consumer is silent for hours;
- **Kafka** gives the addresses of all brokers: the rules must allow every one;
- limit how many messages the broker sends ahead (`prefetch`), because they lie in
  the memory of the program.

## Who is calling: neighbours on loopback

A program that listens for neighbours can learn which program connected: read
`/sys/wsos/peer/127.0.0.1:PORT` with the port of the client. It gives the name from
the manifest.

## Looking at packets

```bash
ssh HOST capture 1000 --for 60s tcp port 443 > f.pcap
```

Open the file in Wireshark. Live capture is in
[Operations](technical/OPERATIONS.md#access-and-network).
