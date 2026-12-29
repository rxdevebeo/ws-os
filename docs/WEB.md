# Web: domains, TLS, files, cache

The gateway of WS-OS does the work of nginx in front of an application: names,
HTTPS, static files, cache, limits. Its settings are the `[server.NAME]` and
`[location.NAME]` sections of the [manifest](MANIFEST.md), with the words of
nginx.

## Without domains

A program with `port = 3000` and no `[server.*]` section answers at port 3000 for
any name. This suits development and machines behind a load balancer.

## Domains

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000

[program.admin]
command = ["/bin/bun", "/app/admin.js"]
profile = "bun"
port = 3001

[server.site]
server_name = ["example.com", "*.example.com"]
default_server = true
proxy_pass = "app"

[server.admin]
server_name = ["admin.example.com"]
allow = ["203.0.113.0/24"]
proxy_pass = "admin"
```

As soon as one `[server.*]` exists, the gateway listens on port 80, and on 443
with TLS; the ports of programs are closed from outside. A request goes to:

1. the server with exactly this name;
2. the longest matching wildcard;
3. the one with `default_server = true`;
4. otherwise the answer is 421.

Point the DNS records of the names to the address of the machine.

## HTTPS

TLS needs a terminator program:

```toml
[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true
```

It supports TLS 1.2 and 1.3 and HTTP/2, resumes sessions, and is the only program
that sees the private keys. HTTP/3 is not supported.

### Certificates from Let's Encrypt

```toml
volume = true

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true

[program.acme]
command = ["/bin/wsos-acme"]
profile = "bun"
port = 3900
acme = true
memory_mib = 64
outbound = ["dns", "acme-v02.api.letsencrypt.org:443"]
env = ["ACME_EMAIL=admin@example.com"]

[server.site]
server_name = ["example.com", "www.example.com"]
ssl_certificate = "acme"
ssl_redirect = true
security_headers = true
root = "/app/public"
```

- The names must already point to the server, and ports 80 and 443 must be open:
  the check goes over HTTP.
- Certificates are kept on the volume and renewed 30 days before the end. After a
  failure the client tries again, from 15 minutes up to a day apart.
- A server takes three new certificates a day at most, also across restarts, so that
  it does not use up the weekly limit of Let's Encrypt. `ssh HOST tls` shows when the
  next one is possible; `tls renew` does not wait.
- Wildcard names are not issued this way: they need a DNS check. Issue such a
  certificate elsewhere and set it by hand.

| What | Command |
| --- | --- |
| Certificates, their source and end | `ssh HOST tls` |
| Issue a new one now | `ssh HOST tls renew site` |

### Your own certificate

```toml
[server.shop]
server_name = ["shop.example.com"]
ssl_certificate = "file"
root = "/app/shop"

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
```

```bash
cat fullchain.pem privkey.pem | ssh HOST tls set shop
```

It works at once, without a restart, and survives releases. `ssh HOST tls set`
without a name sets the common certificate for servers that have none of their
own. The server refuses a certificate that has expired or does not match the key.
A certificate set by hand wins over ACME until `ssh HOST tls reset shop`.

`/.wsos/healthz` turns to 503 when a certificate has less than 7 days left.

### Redirects and headers

- `ssl_redirect = true` sends http to https with code 308: a POST stays a POST.
- `security_headers = true` adds HSTS, `X-Content-Type-Options: nosniff` and
  `Referrer-Policy` if the program did not set them.
- `add_header = ["X-Frame-Options: DENY"]` adds your own.
- `return = "301 https://example.com$request_uri"` answers with a redirect, for
  example from `www` to the main name.

## Locations

```toml
[server.site]
default_server = true
proxy_pass = "app"

[location.api]
server = "site"
path = "/api/"
proxy_pass = "app"
limit_req = "rate=5r/s burst=10 nodelay"
proxy_read_timeout = "2m"

[location.upload]
server = "site"
path = "= /upload"
proxy_pass = "app"
client_max_body_size = "500m"

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

`path = "= /upload"` is an exact path, `"/api/"` a prefix. The exact path wins,
then the longest prefix; the order in the file does not matter. There are no
regular expressions. What a location does not set comes from its server.

## Static files

```toml
[server.site]
default_server = true
root = "/app/public"
try_files = "$uri $uri/ @app"

[location.assets]
server = "site"
path = "/assets/"
root = "/app/public"
expires = "max"

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

- The directory must be inside `/app`, never `/app` itself, so the source is not
  published by mistake.
- `try_files` is tried in order: a file, `$uri.html`, a directory, then a
  program (`@app`), a file (`/index.html` for a single-page application) or
  `=404`.
- **Compression:** the gateway does not compress. Put `app.js.br` and `app.js.gz`
  next to `app.js`, and it sends the one the browser accepts.
- **Browser cache:** `ETag` and 304 answers work by themselves; without `expires`
  the browser asks every time. `expires = "max"` is for files with a hash in the
  name.
- **Never sent:** files that begin with a dot, except `.well-known`, and files
  with the endings of code, databases, keys and logs, such as `.php`, `.sql`,
  `.pem`. `serve_files` allows an ending.
- One range per request is supported, which is enough for video.

### Files that users uploaded

They are in `/files`, not in the release. The application checks the rights and
answers with a header, and the gateway sends the file without the application:

```text
X-Accel-Redirect: /files/2026/photo.jpg
```

See [Data](DATA.md#files-for-uploads).

## Response cache

The gateway caches answers of programs only when the program allows it for shared
caches:

```text
Cache-Control: public, max-age=60, stale-while-revalidate=30
```

- `s-maxage=N` or `public, max-age=N` is required. Only `GET`, answers up to
  1 MiB; never answers with `Set-Cookie`. `Vary` works for `Accept-Encoding`.
- Simultaneous requests for one address wait for a single answer of the program.
- `stale-while-revalidate` serves the old answer while one request gets the new
  one, `stale-if-error` while the program fails.
- Programs share the cache equally. A program may use free space of the others, and
  gives it back when they need it.
- The size is `cache_mib`, addresses included: an answer takes at least 4 KiB
  of it. `proxy_cache = false` turns the cache off for a server or a location.

| What | Command |
| --- | --- |
| Hit ratio and size | `ssh HOST cache` |
| Drop one page, a prefix, everything | `ssh HOST purge /news`, `ssh HOST purge /news/*`, `ssh HOST purge all` |
| The same, but serve the old answer until the new one is ready | `ssh HOST purge soft all` |

A program drops the entries itself by writing a line to `/sys/wsos/cache`:
`purge /news`, `prefix /news/` or `all`. It may write 512 lines per second. Each line
searches the whole cache, so a program that sends many of them while the cache is large
may lose all its entries at once. To refresh many pages, write one `prefix` or `all`.
The cache is in memory: it is empty after a reboot and each machine has its own.

## Limits

| What | Default | Key |
| --- | --- | --- |
| Request body | 64 MiB, then 413 | `client_max_body_size` |
| Time to answer | 30 s, then 504 | `proxy_read_timeout`, `gateway_deadline_ms` |
| Requests from one address | 200 per second, then 429 | `limit_req`, `gateway_rate_per_ip` |
| Connections from one address | 48 to 512, by memory | `limit_conn`, `gateway_conns_per_ip` |
| Request headers | 16 KiB, 100 fields, 5 s, then 431 | fixed |
| Idle connection of a client | 75 s | `gateway_keepalive_s` |
| Client that does not read the answer | 10 s; 30 s if its network is lost and there is room for others | fixed |
| Silent WebSocket | 5 minutes | fixed; send a ping |
| Certificates and names | 64 names in a server | fixed |

When a program is overloaded, requests wait in a short queue; after that the
answer is 503 with `Retry-After`. The gateway finds the number of simultaneous
requests itself, from the time the program takes.

Sites on one port share its places for connections. A program whose visitors wait
for an answer, or hold WebSockets, takes at most three quarters of them; after that
its new requests get 503 with `Retry-After`. The last quarter is divided between the
programs, so a slow site does not close its neighbours. WebSockets and event streams
together take at most half of the places, by the same rule.

HTTPS follows the same rule: the TLS terminator learns the site from the name in the
handshake. When a site has used up its places, a new visitor takes the place of
another visitor of the same site, or the connection is closed. Several names that lead
to one program count as one site. Requests over HTTP/2 count together with the
connections: above its share a site gets `REFUSED_STREAM`, and the browser may send
the request again.

A TLS handshake costs far more processor time than a request. Handshakes wait for
the open connections, and an address that has just used much time for them goes after
the others. The terminator has about 9 places for connections in every MiB of its
`memory_mib`, but at least 160.

A limit for an address behind which many people sit, an office or a mobile
network, must be generous: raise `gateway_rate_per_ip` if honest visitors get 429.

## WebSocket, server-sent events, long answers

WebSocket and event streams work without settings, over HTTP/1.1. The limit of
30 s is for the beginning of the answer, not for its length. If the program thinks
longer, raise `proxy_read_timeout` for that location.

On a deployment open WebSockets are closed when the old instance stops: clients
must reconnect.

## Behind a load balancer or CDN

```toml
trusted_proxies = ["10.0.0.0/16"]
```

Then `X-Forwarded-For` and the PROXY protocol are accepted from these networks,
and limits count the real visitor. Without it all visitors look like one address
and get 429. List only networks of the proxy: everyone else in the list could
forge their address.

Malformed requests count against the visitor too, when `X-Forwarded-For` in them
is clear. A banned visitor gets 403: its packets cannot be dropped, because they
come from the balancer.

Let the balancer check a page of the program, for example its `health` path. If the
cloud also replaces machines that fail a check, give that check `/.wsos/alive`:
[which address for what](MONITORING.md#health-of-the-machine).

## Coming from nginx

| nginx | WS-OS |
| --- | --- |
| `server`, `server_name`, `default_server`, `location` | The same words; no regular expressions |
| `proxy_pass http://backend` | `proxy_pass = "program"`; another machine is reached by a program, not by the gateway |
| `root`, `alias`, `index`, `try_files`, `expires`, `add_header`, `return` | The same |
| `allow`, `deny` | The same; `deny` is checked first |
| `limit_req`, `limit_conn` | Per address, without zones |
| `client_max_body_size`, `proxy_read_timeout` | The same |
| `gzip` | Ready `.br` and `.gz` files, or the application |
| `upstream` with several servers | `instances` |
| `rewrite`, `if`, `map`, `auth_basic` | None: do it in the application |
| `ssl_certificate` with files | `file`, `acme` or `off` |

## Several sites on one machine

Sites are isolated as programs: own data, budgets and rights. Two notes on names:

- Subdomains of one domain share cookies set for the domain. Use cookies with the
  prefix `__Host-` for login.
- A request whose `Host` does not match the name in TLS is refused with 421.
