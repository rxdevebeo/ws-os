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
profile = "wsos"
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
- `csrf_protection = true` refuses what a page of another site sends with the cookies
  of your visitor, see [below](#requests-from-other-sites).
- `add_header = ["X-Frame-Options: DENY"]` adds your own. A header that has one value
  (`Permissions-Policy`, `X-Frame-Options`, `Referrer-Policy`, HSTS, `nosniff` and the
  `Cross-Origin-*` policies) replaces the one of the program. For what a page may load
  and use see [below](#what-a-page-may-do).
- `return = "301 https://example.com$request_uri"` answers with a redirect, for
  example from `www` to the main name.

### Login cookies

A program on `blog.example.com` can set a cookie for the whole `example.com`. If it is
captured, it gives visitors of `shop.example.com` a session that the attacker knows.
Name the login cookies of a site, and only the site itself can set them:

```toml
[server.shop]
server_name = ["shop.example.com"]
proxy_pass = "shop"
ssl_redirect = true
session_cookies = ["sessionid"]

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true

[program.shop]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

The program still sets and reads `sessionid`. The browser keeps `__Host-sessionid` with
`Secure`, `HttpOnly` and `Path=/`, and does not take a cookie with this name from
another site or over HTTP. A plain `sessionid` from a browser does not reach the program.

- Visitors log in again once, when you turn this on or off: the old cookie has the old
  name.
- It works over HTTPS only. Over HTTP the named cookies go neither way, so nobody
  can log in there.
- Name only cookies that scripts of the page do not read. A CSRF token that a script
  copies into a header does not belong here.
- The site cannot share this cookie with its subdomains.
- It does not help against a script inside your own page. For that see the next section.

### Login before the program

A hole in the login page of a program is open to everyone. With `auth_request` the
gateway first asks another program, such as Authelia, and a stranger does not reach
yours:

```toml
[server.site]
default_server = true
proxy_pass = "app"
auth_request = "auth/api/verify"
auth_headers = ["Remote-User"]

[location.login]
server = "site"
path = "/login/"
proxy_pass = "auth"
auth_request = "off"

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000

[program.auth]
command = ["/bin/bun", "/app/auth.js"]
profile = "bun"
port = 3100
```

Before each request the gateway sends `GET /api/verify` to the program `auth`, with the
headers of the visitor but without the body. The original request is in
`X-Forwarded-Method`, `X-Forwarded-Host` and `X-Forwarded-Uri`, and the same in
`X-Original-Method`, `X-Original-URI` and `X-Original-URL`.

| Answer | What happens |
| --- | --- |
| 2xx | The request goes on. The visitor gets `Set-Cookie` of this answer, except with a file from `root` |
| 301, 302, 303, 307, 308, 401, 403, 429 | The visitor gets this code with `Location`, `WWW-Authenticate`, `Retry-After` and `Set-Cookie`, without the body |
| Anything else, no answer in 10 s, the program is down | 503 `Login Check Failed`. A failure never opens access |

- `auth_headers` name the visitor for your program. Their values come only from the
  answer of the login program. The same headers from a visitor are dropped, also where
  `auth_request = "off"`: keep `auth_headers` for the whole site.
- A program that does not understand such headers asks for its own login once more.
- Files from `root` are checked too. `return` and the certificate check of Let's
  Encrypt are not.
- Each request waits for one more answer. On a server with 2 cores and a login program
  that answers at once this adds about 0.1 ms, and the most requests per second for a
  tiny page fall by about 40%.
- The answer is asked for again each time, so a logout works at once. Answers of
  the program behind the check are not kept in the [response cache](#response-cache).
- Another program on the same machine can go around the check only if you let it
  connect: `"127.0.0.1:3000"` in its `outbound`.

### Login with a client certificate

`ssl_client_keys` closes a whole site, for example an admin panel, to everyone without
a key from the list. A stranger does not even see the login page, and a stolen cookie
or password is useless without the key.

Make a key and a certificate for each person or device. The certificate signs itself,
no authority is needed:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=anna laptop" -keyout anna.key -out anna.pem
openssl x509 -in anna.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
openssl pkcs12 -export -inkey anna.key -in anna.pem -out anna.p12
```

The second command prints the sum for the manifest. The third makes a file to import
into the browser or the system.

```toml
[server.admin]
server_name = ["admin.example.com"]
proxy_pass = "admin"
ssl_redirect = true
ssl_client_keys = ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true

[program.admin]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

- Without a key from the list the TLS handshake fails. Over HTTP and behind a load balancer
  that ends TLS the answer is
  `403 Client Certificate Required`.
- To take a key away, remove it from the list and deploy. Its open connections close too.
- Only the key matters. The dates and names in the client certificate are not checked.
- Other sites of the machine do not ask visitors for a certificate.
- The program does not learn whose key it was: keep its own login.
- The site does not resume TLS sessions: each new connection does the full handshake.

### What a page may do

If somebody puts a script into a page of yours, the browser runs it. Two headers tell
the browser what your pages need, and it refuses the rest:

```toml
[server.site]
default_server = true
proxy_pass = "app"
security_headers = true
add_header = ["Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()"]

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

- **Try it first.** Write `Content-Security-Policy-Report-Only:` instead. The browser
  blocks nothing and names in its console (F12) what it would block. Add the addresses
  you need, such as `img-src 'self' https://images.example.com`, then drop
  `-Report-Only`.
- Scripts and styles inside the page (`<script>…</script>`, `onclick=`) stop too. Move
  them to files. `'unsafe-inline'` allows them, and with it most of the use is gone.
- **The program cannot loosen it.** If the program sends its own
  `Content-Security-Policy`, the browser applies both. `Permissions-Policy` of the
  program is replaced by yours.
- **Stronger:** serve scripts from the release and allow only them. A captured program
  then cannot put a script of its own into a page:

  ```toml
  [server.site]
  default_server = true
  proxy_pass = "app"
  add_header = ["Content-Security-Policy: script-src https://example.com/assets/; object-src 'none'; base-uri 'none'"]

  [location.assets]
  server = "site"
  path = "/assets/"
  root = "/app/public"

  [program.app]
  command = ["/bin/bun", "/app/server.js"]
  profile = "bun"
  port = 3000
  ```

- A captured program still sees what visitors send to it: the policy protects the
  browser, not the data in the forms.

### Error pages

When a program does not answer, the gateway answers for it with a line of text. Give
visitors a page of your release instead:

```toml
[server.site]
default_server = true
proxy_pass = "app"
error_page = ["502 503 504 quarantine /app/public/down.html", "429 /app/public/busy.html"]

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

- The code of the answer and `Retry-After` stay. Only a request that accepts
  `text/html` gets the page: an API still gets the short text.
- An error that the **program itself** answers stays as it is.
- `quarantine` is the page while the program is in
  [quarantine](SECURITY.md#breaches); without it the page of 503 is used, and without
  both a plain "Under maintenance".
- The file ends with `.html` or `.htm`, is inside `/app` and is up to 64 KiB. Put
  styles and pictures into it: the program that serves them may be down.
- 429 is for `limit_req` and `limit_conn`. An address above `gateway_rate_per_ip` gets
  the short text, because the site is not known yet.
- To let the page look again by itself, reload it after a random time, so that not all
  visitors return at once:

  ```html
  <script>setTimeout(() => location.reload(), 10000 + Math.random() * 20000)</script>
  ```

### Requests from other sites

A page of another site can send a form to your site, and the browser adds the cookies
of your visitor. With `csrf_protection = true` the gateway answers such requests with
403 `Cross-Site Request Refused`, and the program does not see them. It checks every
method except `GET`, `HEAD` and `OPTIONS`, and the opening of a WebSocket.

- The browser itself names the page: `Sec-Fetch-Site`, or `Origin` when there is no
  such header. Another name of the same `[server.*]` is your own site.
- If a site of **another program** is on the same domain, such as `blog.example.com`
  next to `shop.example.com`, its pages are refused too.
- A request without both headers passes: webhooks and programs do not send them.
- A `GET` that changes something is not protected. Do not write such addresses.

Some pages of other sites must send forms to you: the return from a SAML or OIDC
login with `form_post`, some payment pages, an API with CORS. Name their paths:

```toml
[server.site]
default_server = true
proxy_pass = "app"
csrf_protection = true

[location.login-return]
server = "site"
path = "= /saml/acs"
csrf_protection = false

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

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
- **Compression:** `wsos deploy` and `wsos dev` put `app.js.br` and `app.js.gz` next
  to `app.js` in the release, and the gateway sends the one the browser accepts. This
  is for text files (HTML, CSS, JavaScript, JSON, SVG, WebAssembly, fonts without
  their own compression) from 1 KiB to 16 MiB. A copy that you made yourself stays.
  `precompress = false` at the top of the manifest turns it off. The gateway does not
  compress on the go: answers of a program go out as they are.
- **Pictures:** put `photo.jpg.avif` and `photo.jpg.webp` next to `photo.jpg` (or
  `.jpeg`, `.png`). The page keeps the address `photo.jpg`, and the gateway sends the
  shortest file of a type that the browser names in `Accept`. You make these files
  yourself: WS-OS does not convert pictures.
- **Browser cache:** `ETag` and 304 answers work by themselves; without `expires`
  the browser asks every time. `expires = "max"` is for files with a hash in the
  name.
- **Never sent:** files that begin with a dot, except `.well-known`, and files
  with the endings of code, settings, databases, keys and logs, such as `.php`,
  `.yaml`, `.ini`, `.sql`, `.pem`. `serve_files` allows an ending: a site that publishes
  its `openapi.yaml` needs `serve_files = [".yaml"]`.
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

- `s-maxage=N` or `public, max-age=N` is required. Only `GET`, answers with
  `Content-Length` up to 1 MiB; never answers with `Set-Cookie`. `Vary` works for `Accept-Encoding`.
- Simultaneous requests for one address wait for a single answer of the program.
- `stale-while-revalidate` serves the old answer while one request gets the new
  one, `stale-if-error` while the program fails.
- Programs share the cache equally. A program may use free space of the others, and
  gives it back when they need it.
- The size is `cache_mib`, addresses included: an answer takes at least 4 KiB
  of it. `proxy_cache = false` turns the cache off for a server or a location.

### A page while the program is down

Many programs send no `Cache-Control`, and there is nothing to show when they fail. Name
the pages that are the same for everyone:

```toml
[server.site]
default_server = true
proxy_pass = "app"

[location.news]
server = "site"
path = "/news/"
stale_on_error = "24h"

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

While the program works, each visitor gets its answer. When it crashes, does not answer
or answers 500, 502, 503 or 504, a visitor without cookies gets the last copy of the
page, not older than 24 hours, with `X-Cache: stale`.

- A request with `Cookie` or `Authorization` neither makes a copy nor gets one. Cookies
  of analytics count too.
- An answer with `Set-Cookie`, `private`, `no-store`, or a `Vary` other than
  `Accept-Encoding` is not copied. Neither is one with `must-revalidate` or
  `proxy-revalidate`: the program forbids to show it when it is old, and that is
  stronger than `stale_on_error`. Only code 200 and up to 1 MiB.
- A page that depends on something else, such as the address of the visitor or
  `Accept-Language`, must say so in `Vary`. Otherwise do not name its path.
- The copy of a page is renewed by visits, at most every few seconds. A page that
  nobody opened has no copy, and `purge` drops it.
- Copies are in the response cache: with `proxy_cache = false` or `auth_request` there
  are none. In quarantine the visitor sees the quarantine page.

| What | Command |
| --- | --- |
| Hit ratio and size | `ssh HOST cache` |
| Drop one page, a prefix, everything | `ssh HOST purge /news`, `ssh HOST purge /news/*`, `ssh HOST purge all` |
| The same, but serve the old answer until the new one is ready, for 30 seconds at most | `ssh HOST purge soft all` |

After `purge soft` the old answer is served for up to 30 seconds, also while the program
fails. Then visitors get the error of the program, even if `stale-while-revalidate`
or `stale-if-error` allowed more.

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
| Request headers | 16 KiB, 100 fields, then 431 | fixed |
| Time to receive the headers | 5 s, 1 s when connections run short; then the connection is closed without an answer | fixed |
| Wait for the first request on a new connection | 15 s, 1 s when connections run short | fixed |
| Idle connection of a client | 75 s | `gateway_keepalive_s` |
| Client that does not read the answer | 10 s; 30 s if its network is lost or drops packets and there is room for others | fixed |
| Silent WebSocket | 5 minutes | fixed; send a ping |
| Certificates and names | 64 names in a server | fixed |

The program gets a request with a body up to 64 KiB when all of it has come. A longer
body starts after its first 16 KiB, one without `Content-Length` at once, and the rest
arrives at the speed of the visitor. With PHP or synchronous Python a slow upload holds
a worker all this time. `request_buffer = "2m"` in a server or a location makes the
gateway receive bodies up to this size, 16 MiB at most, before the program gets the
request:

- Only bodies with `Content-Length`, as browsers send. Longer ones start when the buffer
  is full.
- All such bodies together take at most a quarter of the memory of the gateway, about
  5 MiB and 20 KiB for each connection it can hold. When it is used up, bodies pass at
  the speed of the visitor again.
- Bun, Node and Go do not need it: a waiting request costs them little.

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

WebSocket and event streams work without settings. Event streams go over HTTP/2 too:
many of them share one connection with the other requests of the page. WebSocket goes
over HTTP/1.1, and browsers choose that by themselves. `limit_conn` counts requests, not
open WebSockets: one address may hold an eighth of the places for them, but at least 4. The limit of
30 s is for the beginning of the answer, not for its length. If the program thinks
longer, raise `proxy_read_timeout` for that location.

On a deployment open WebSockets are closed when the old instance stops: clients
must reconnect. Make it unnoticeable:

- **The program** says goodbye when it gets `SIGTERM`. New connections already go to
  the new instance. Code 1012 means "the service restarts":

  ```js
  const open = new Set();             // add in open(ws), delete in close(ws)
  process.once("SIGTERM", () => {
    for (const ws of open) ws.close(1012, "restart");
    setTimeout(() => process.exit(0), 500);
  });
  ```

  It has `stop_timeout_s` (10 s) for that. With many clients close them in portions, so
  that they do not all return at the same moment.
- **The page** connects again after a random time, longer after each failure, and asks
  for what it missed:

  ```js
  let failures = 0;
  function connect() {
    const ws = new WebSocket("wss://example.com/live");
    ws.onopen = () => { failures = 0; };
    ws.onclose = () => {
      const most = Math.min(30000, 1000 * 2 ** failures++);
      setTimeout(connect, Math.random() * most);
    };
  }
  connect();
  ```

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
| `gzip` | Files of `root`: `wsos deploy` compresses them. Answers of a program: the application |
| `upstream` with several servers | `instances` |
| `rewrite`, `if`, `map`, `auth_basic` | None: do it in the application |
| `ssl_certificate` with files | `file`, `acme` or `off` |

## Several sites on one machine

Sites are isolated as programs: own data, budgets and rights. Two notes on names:

- Subdomains of one domain share cookies set for the domain. Use cookies with the
  prefix `__Host-` for login.
- A request whose `Host` does not match the name in TLS is refused with 421.
