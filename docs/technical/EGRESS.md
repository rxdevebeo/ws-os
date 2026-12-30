# Outbound HTTP through the gateway

Applications send alerts, logs, mail, payments and webhooks to addresses their
users enter. A captured application must not turn this into free access to the
network, and a burst of messages during an incident must neither lose the
important ones nor stop the application.

So the application knows neither addresses nor keys. It writes to a named
channel of the program `/bin/wsos-out` on the loopback interface. Where the
channel leads, with which key, what its limits are and what happens above them
is set in a rules file signed together with the release. The same program sends
kernel warnings and the machine log.

[Code](../../userland/tls-rs/src/out/mod.rs). Tests: `tools/test-notify.sh`
(alerts and log), `tools/test-broker.sh` (payments), `tools/test-out.sh`
(burst, queue, application addresses).

## Manifest

```toml
volume = true

[program.shop]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
outbound = ["127.0.0.1:7001"]        # the gateway port only

[program.out]
command = ["/bin/wsos-out", "/app/out.toml"]
profile = "wsos"
listen = ["7001"]
notify = true                        # kernel log and owner commands
memory_mib = 64
outbound_kib_s = 2048                # this cap holds even if the gateway is captured
outbound_conns_min = 300
secrets = ["alerts_url", "pay_key", "mail_key", "hook_key"]
env = ["OUT_HOST=web-1"]
outbound = ["dns:*", "*:443"]
```

The kernel decides who is asking: nobody else can take the gateway port, and a
program reaches the loopback interface only by an explicit `outbound` rule. A
broad `*:port` does not lead there. Every program has its own port and its own
list of channels. `NAME` in `[app.NAME]` is the name of the program in the
manifest: the gateway asks the kernel who has connected, answers `403` to any
other program or job and warns the owner. So an `outbound` rule with a wrong port
does not let one program spend the quotas of another. A job that sends requests
itself needs its own `[app.NAME]` with its own port.

Without a `to = "dynamic"` channel, list the names instead of `*:443`:
`"dns", "api.example.com:443"`. `*:443` does not lead to private addresses: list
a provider in a private network by address or name.

`outbound_conns_min` is shared out: a tenth stays for the gateway itself, the queues
and the warnings of the kernel, and the rest is split equally between the
applications. So is the limit of 600 DNS questions per minute. An application over
its share gets `503` with `Retry-After`, and the others keep working. Requests that
reuse an open connection do not count. A channel with `stream = true` or a host the
application chooses opens a new one more often: raise `outbound_conns_min` for it.

The binary comes into the base with the TLS terminator (`TLS_BIN`,
`tools/bun-rootfs.sh`).

| Variable | What it sets |
| --- | --- |
| `OUT_HOST` | Machine name in messages. Without it, the machine address |
| `OUT_STATE` | Directory for quotas, the queue and addresses, `/data/out` by default. `queue` and `refuse` channels need `volume = true` |
| `OUT_SECRETS` | Secrets directory, `/run/secrets` by default |
| `OUT_CA_FILE` | PEM with an additional root. Public roots are built in |

Channels with `from` and with `to = "dynamic"` need `notify = true`; a manifest
may have one such program. Payments are better placed in a second instance of
`wsos-out` with its own rules, secrets and port: it does not need `notify`.

## Rules

```toml
[app.shop]                         # the program and its port
listen = 7001
channels = ["alerts", "hooks", "mail", "refund", "pay"]

[channel.alerts]
to = "secret:alerts_url"           # the address is a secret: Slack, Mattermost, Discord
from = "kernel"                    # kernel warnings and errors come here too
overflow = "merge"
per_hour = 20

[channel.logs]
to = "https://logs.example.com/in"
from = "log"                       # kernel log and program output: no application changes
overflow = "merge"
mib_per_day = 500

[channel.hooks]
to = "dynamic"                     # the application adds addresses
overflow = "queue"
sign = "hook_key"                  # the signing key of each address is derived from it
new_per_day = 10
total = 500
hold = "10m"                       # pause before the first delivery: time to deny it
approve = false                    # true: the owner approves every address
per_target_day = 2000

[channel.mail]
to = "https://api.mail.example/v1/send"
secret = "mail_key"
overflow = "queue"
per_day = 5000

[channel.refund]
to = "https://api.example.com/v1/refunds"
secret = "pay_key"
forward = ["Idempotency-Key"]
overflow = "refuse"
per_day = 200

[channel.pay]
to = "https://api.example.com"     # the path comes from the request, by [allow.*] rules
secret = "pay_key"
overflow = "refuse"

[allow.charge]
channel = "pay"
request = "POST /v1/charges"
body = "json"
fields = ["amount", "currency", "customer"]
max = ["amount=5000"]
per_day = 1000
```

The file is part of the application and is signed with the release, so a
captured program cannot change it. `wsos deploy` and `wsos rights HOST --manifest
wsos.toml --app .` show the changed lines, `--same-rights` refuses them, and a release
of the [code-only key](../DEPLOY.md#what-a-code-only-key-cannot-change) cannot change
them. `ssh HOST release gateway /app/out.toml` prints the rules in effect. An unknown key is a startup error,
so a typo in a limit does not remove the limit. The file is named as a command
argument, not in a variable, so a new release restarts the gateway.

| `overflow` | Above the limit | Use it for |
| --- | --- | --- |
| `merge` | Identical messages are merged: the first three in full, then a count | Alerts, logs |
| `queue` | Waits on the volume and is sent later, with retries | Webhooks, mail |
| `refuse` | An immediate 429 with `Retry-After` | Payments |

Common channel keys:

| Key | What it sets |
| --- | --- |
| `to` | `https://…`, `"secret:NAME"` (the address is in a secret, read on every delivery) or `"dynamic"`. In the path and the query string `{NAME}` stands for a secret: `https://api.example.com/bot{bot_token}` |
| `secret`, `header` | The key and the header for it, `Authorization: Bearer {}` by default |
| `token` | Instead of `secret`: a token the gateway gets itself, see [Tokens](#tokens-oauth-20) |
| `aws` | Instead of `secret`: every request is signed for AWS, see [Signatures](#signatures-aws) |
| `cert` | A client certificate (mTLS): the name of a secret with the certificate chain and its private key in PEM, the key without a password. Works together with the other keys; a new secret works at once |
| `http2` | `true`: the gateway talks to the recipient over HTTP/2, for services that accept nothing else (`queue`, `refuse`). The application still uses HTTP/1.1. Not for WebSocket |
| `hmac` | Every request is signed with HMAC or a private key, see [Signatures](#signatures-hmac-and-private-keys) |
| `headers` | Fixed headers: `["User-Agent: my-app/1", "X-Api-Key: {NAME}"]`, where `{NAME}` stands for a secret |
| `forward` | Program headers passed to the recipient (`queue`, `refuse`) |

Keys are sent over HTTPS only and are read on every request, so a new secret
works at once. In an address a key is percent-encoded: it cannot add a path
segment or a field. A secret cannot stand in the host name, so the rules show
where each key goes. Examples for bots and other services are in
[EXTERNAL-APIS.md](../EXTERNAL-APIS.md).

## Tokens: OAuth 2.0

Some services do not accept a permanent key: it has to be exchanged for a token
that works for about an hour. The gateway does this itself. The application sees
neither the key nor the token.

```toml
[app.shop]
listen = 7001
channels = ["files"]

[token.google]
grant = "service_account"
url = "https://oauth2.googleapis.com/token"
secret = "google_key"              # the JSON key file as it was downloaded
scope = "https://www.googleapis.com/auth/drive.readonly"

[channel.files]
to = "https://www.googleapis.com/drive/v3"
token = "google"
overflow = "refuse"

[allow.list]
channel = "files"
request = "GET /files"
```

| Key | What it sets |
| --- | --- |
| `grant` | `authorization_code`, [for customers who sign in](#keys-of-your-customers); `jwt`, [see below](#tokens-the-gateway-makes-jwt); `client_credentials`; `service_account` for a request signed with an RSA key (RFC 7523, RS256); `refresh_token` for access on behalf of a user |
| `url` | Where tokens are issued: `https://…`. The `token_uri` of a key file is not used: the rules decide where the key goes. The name must be in `outbound` of the gateway |
| `secret` | The client secret; the JSON key file with `client_email`, `private_key` and `private_key_id`; or the refresh token |
| `scope` | Permissions, separated by spaces. Ask for the narrowest ones |
| `client_id` | For `client_credentials` and `refresh_token` |
| `client_secret` | For `refresh_token`: the name of the secret with the client secret, if the service gave one |
| `client_auth` | `"body"` (by default) or `"basic"`: how the name and the client secret are sent |
| `subject` | For `service_account`: the user to act for, if the service allows it |
| `params` | More fields: `["audience=https://api.example.com/"]` |

- A token is requested on the first use and kept in memory only. While it is in
  use, a new one is requested in advance, up to 5 minutes before the end.
- A new secret works at once. When the provider answers 401, a token older than
  a minute is dropped and the next request gets a new one. The gateway does not
  repeat the request itself.
- When no token can be obtained, the application gets `503` and no quota is
  spent. The gateway waits from 1 second to 1 minute between attempts. If the
  server refuses the key, the owner gets a warning; the `out` command shows the
  reason.
- Some services replace the refresh token on every use. The gateway keeps the new
  one on its volume, encrypted with a key made from the secret: a copy of the
  volume is useless without it. A new secret cancels what was kept. Restoring an
  old copy of the volume may bring back a token that no longer works; then set
  the secret again.

### Tokens the gateway makes: `jwt`

Some services give no token server: you sign a short token (JWT) with your
private key yourself. The gateway does it, and the key does not leave it:

```toml
[app.shop]
listen = 7001
channels = ["store"]

[token.store]
grant = "jwt"
algorithm = "ES256"
secret = "store_key"                 # the key file, PEM
key_id = "2X9R4HXF34"
issuer = "57246542-96fe-1a63-e053-0824d011072a"
audience = "appstoreconnect-v1"
life = "15m"

[channel.store]
to = "https://api.appstoreconnect.apple.com/v1"
token = "store"
overflow = "refuse"

[allow.apps]
channel = "store"
request = "GET /apps"
```

| Key | What it sets |
| --- | --- |
| `algorithm` | `RS256`, `PS256`, `ES256` or `EdDSA` |
| `secret` | The private key: PEM that begins with `BEGIN PRIVATE KEY` (PKCS#8). Convert other files with `openssl pkcs8 -topk8 -nocrypt -in KEY -out KEY.pem` |
| `key_id`, `issuer`, `subject`, `audience`, `scope` | `kid`, `iss`, `sub`, `aud` and `scope` of the token |
| `life` | From `"1m"` to `"1d"`, `"10m"` by default. The time of issue is set 30 seconds back for clocks that are behind |
| `params` | Other claims, as strings: `["bid=com.example.app"]` |

Push notifications of Apple (APNs) take the same kind of token and only HTTP/2:

```toml
[app.shop]
listen = 7001
channels = ["push"]

[token.apple]
grant = "jwt"
algorithm = "ES256"
secret = "push_key"                  # the .p8 file
key_id = "ABC123DEFG"
issuer = "DEF123GHIJ"                # the team ID
life = "50m"

[channel.push]
to = "https://api.push.apple.com"
token = "apple"
http2 = true
headers = ["apns-topic: com.example.app"]
forward = ["apns-push-type", "apns-priority", "apns-expiration"]
overflow = "refuse"

[allow.push]
channel = "push"
request = "POST /3/device/*"
body = "json"
fields = ["aps.*"]
per_day = 50000
```

A token is used again until shortly before its end. Services that want the
address of each request inside the token are not covered.

## Signatures: AWS

AWS and compatible storage do not take a key in a header: every request is
signed with it (Signature Version 4). The gateway signs, the application sends a
plain request.

```toml
[app.shop]
listen = 7001
channels = ["photos"]

[aws.main]
key_id = "AKIAEXAMPLE"             # the access key ID is not a secret
secret = "aws_secret"              # the secret access key
region = "eu-central-1"
service = "s3"

[channel.photos]
to = "https://my-bucket.s3.eu-central-1.amazonaws.com"
aws = "main"
overflow = "refuse"
body_mib = 10

[allow.upload]
channel = "photos"
request = "PUT /photos/*"
body = "raw"
type = "image/jpeg"
headers = ["If-None-Match: *"]     # S3 refuses to overwrite a file
per_day = 1000
```

- Works with `refuse` and `queue`. The path, the fields, the body and every
  header from `headers` and `forward` are signed.
- The AWS SDK works through such a channel: its own signature is dropped, and a
  body in its wrapping (`aws-chunked`) is unwrapped before it is checked by the
  rules and signed. A damaged wrapping is refused with 400. The checksum that the
  SDK puts after the body is dropped too: the signature covers the whole body.
- The machine clock must be right: AWS refuses a signature that is more than
  15 minutes off.
- On an EC2 machine with a role there is no permanent key at all: write
  `role = "ec2"` instead of `key_id` and `secret`, and add `169.254.169.254:80`
  to `outbound` of the gateway only. The gateway takes the temporary key from the
  metadata service (IMDSv2) and renews it. Do not use this outside AWS: in
  someone else's network anyone may answer at that address.
- Other temporary keys need `headers = ["X-Amz-Security-Token: {NAME}"]`;
  somebody has to renew the secrets.
- Some services, such as DynamoDB, name the operation in the header
  `X-Amz-Target` and have their own type of JSON: set both in the rule with
  `headers` and `type`. Do not put `X-Amz-Target` in `forward`, otherwise the
  application chooses the operation.

## Signatures: HMAC and private keys

Exchanges, payment systems and others sign a text made of the time, the method,
the path and the body. Each has its own order, so the rules describe it:

```toml
[app.shop]
listen = 7001
channels = ["bank"]

[hmac.bank]
secret = "bank_secret"
text = "{time}{method}{path}{body}"
time = "ms"
headers = ["X-Timestamp: {time}"]
header = "X-Signature: {}"

[channel.bank]
to = "https://api.bank.example"
hmac = "bank"
overflow = "refuse"

[allow.balance]
channel = "bank"
request = "GET /v1/balance"
```

| Key | What it sets |
| --- | --- |
| `secret` | The key of the signature. It never leaves the gateway |
| `key` | How the key is written: `"text"` (by default), `"base64"` or `"hex"` |
| `text` | What is signed. `{path}` includes the query string, `{query}` is the query string alone, `{NAME}` is a secret. It must cover the path, the query or the body |
| `hash`, `output` | `"sha256"` (by default) or `"sha512"`; `"hex"` (by default) or `"base64"` |
| `time` | `{time}` in seconds `"s"` (by default), milliseconds `"ms"` or as `"iso"` |
| `headers` | Headers with the time and other parts |
| `time_field` | The field of the query string for the time; it is signed with the rest |
| `header` or `query` | Where the signature goes: a header with `{}`, or the last field of the query string |

A service may ask for a private key instead of a shared one. Then `algorithm`
stands in place of `key` and `hash`, and the secret is a key in PEM
(`BEGIN PRIVATE KEY`, PKCS#8):

```toml
[hmac.bank]
secret = "bank_key"
algorithm = "rsa-sha256"
text = "{method}{path}{body}"
header = "X-Signature: {}"
output = "base64"
```

| `algorithm` | Signature |
| --- | --- |
| `rsa-sha256` | RSA, PKCS #1 v1.5 |
| `rsa-pss-sha256` | RSA-PSS with a salt of 32 bytes |
| `ecdsa-p256-sha256` | ECDSA P-256 in DER, as `openssl` writes it |
| `ecdsa-p256-sha256-raw` | The same, 64 bytes: `r` and `s` |
| `ed25519` | Ed25519 |

An access key next to the signature is set as usual, with `secret` and `header`
of the channel. Schemes with several rounds of hashing do not fit this template.

## Incoming signatures: `verify`

Some services sign what they send you with the same key that opens their whole
API: the bot token, the secret of the application. The key stays in the
gateway, and the program asks it whether the signature is right:

```toml
[app.shop]
listen = 7001
verify = ["webapp", "meta", "slack"]

[verify.webapp]
secret = "telegram_token"
scheme = "telegram-mini-app"

[verify.meta]
secret = "meta_app_secret"
header = "X-Hub-Signature-256: sha256={}"

[verify.slack]
secret = "slack_signing_secret"
text = "v0:{time}:{body}"
header = "X-Slack-Signature: v0={}"
time_header = "X-Slack-Request-Timestamp"
```

The program sends `POST /verify/NAME` with the body and the headers exactly as
they came. The answer is `200 {"valid":true}` or `403 {"valid":false,"error":…}`.
The gateway does not tell the right signature, so a captured program cannot
forge one.

| Key | What it sets |
| --- | --- |
| `scheme` | `"telegram-mini-app"`: the body is `initData`. `"telegram-login"`: the body is the query string of the Login Widget. Without `scheme` the signature is in a header |
| `header` | The header with `{}` in place of the signature |
| `text` | What is signed: `{body}` (by default) and `{time}` with fixed text |
| `time_header`, `time` | The header with the time that `text` covers, in seconds `"s"` (by default) or milliseconds `"ms"` |
| `max_age` | Older data is refused: `"5m"` by default, `"1d"` for Telegram. Without a time the same request can be sent again: remember its number |
| `key`, `hash`, `output` | As in [HMAC](#signatures-hmac-and-private-keys) |

The body is at most 256 KiB. If a service gives a separate secret only for
signatures, the program may hold that secret itself.

## Alerts and logs: `merge`

`POST /alerts` with text (up to 8 KiB) or a JSON object with a `text` field. The
answer is an immediate `202`: the application does not wait for the recipient.
The connection may stay open.

- Messages that differ only in numbers count as identical. The first three go
  out at once, then a count every `repeat` (`"1h"` by default).
- `per_hour` (20 by default) limits each source. The kernel and every program
  are counted separately, so a flood of application errors does not push out
  kernel warnings. Nothing is lost above the limit: messages wait and keep
  merging. Up to 1000 different messages are kept per source; the rest shows up
  as "skipped N".
- An application alert is marked with the application name and its line breaks
  are removed, so an application cannot pose as the kernel.
- The JSON is understood by Slack and Mattermost (`text`) and Discord
  (`content`). For your own handlers there are `source` (`kernel` or
  `program`), `groups` (text and count) and `events` (full records).

A channel with `from = "log"` sends the whole machine log, one with
`from = "output"` only program output (`programs = ["shop"]` for named ones).
Applications do not write to it. The address is `https://`, `http://` or
`tcp://NAME:PORT`; `format` is `json` (NDJSON) or `logfmt`. Above `mib_per_day`
records are skipped and their count stays in the recipient's log. Program output
may use three quarters of the limit, the kernel has the rest.

**When the recipient is down**, delivery is retried with pauses of up to
5 minutes. Alerts wait in gateway memory, the log in the kernel ring. What did
not fit is counted in `notify_lost_bytes` and marked by a line in the
recipient's log. After a gateway restart the last batch may repeat, and unsent
program alerts are lost.

## Mail and webhooks: `queue`

`POST /mail` with a body of up to 256 KiB. The answer `202 {"id":"…"}` comes
once the message is on the volume: it survives a reboot and an unavailable
recipient.

- Retries pause from 5 seconds to 5 minutes, or up to an hour by `Retry-After`,
  until `keep` (`"3d"` by default) runs out. Codes 400, 410, 413, 415 and 422
  are final; `final = ["403"]` adds more 4xx codes, except 408 and 429. The owner
  is warned about both expired and rejected messages.
- The queue is finite: `queue_max` (1000 messages) and `queue_mib` (16). When it
  is full, the answer is `503` with `Retry-After` and a warning, not a silent
  loss.
- `per_minute` and `per_day` limit sending; the excess waits. Retries do not
  count.
- Order is not guaranteed, and delivery is at least once. The recipient
  recognizes a repeat by `Idempotency-Key`: the number from the answer, or a key
  the application sent itself (up to 64 letters, digits, `-` and `_`). While a
  message with that key is queued, a second one is not accepted and the answer
  is the same.
- Several applications may write to one channel, and a captured one does not
  stop the others. `queue_max`, `queue_mib`, `per_minute` and `per_day` are
  split between them equally, and a share that is not used is not lent. Each has
  its own order and its own pauses. The recipient and the answer get the key with
  the application name, `shop:order-7`, so nobody can take the key of another
  application. A retry key of the provider in `forward` (`PayPal-Request-Id`) is
  replaced as in a `refuse` channel. Limits too small to split are a startup error.
- `sign` signs the body by
  [Standard Webhooks](https://www.standardwebhooks.com/): `webhook-id`,
  `webhook-timestamp`, `webhook-signature`. The secret is `whsec_…` or any
  string.

## Application addresses: `to = "dynamic"`

| Request | Answer |
| --- | --- |
| `POST /hooks/targets` with `{"url":"https://…"}` | `201 {"id","state","secret"}`; for the same address, `200` and the earlier number |
| `POST /hooks/ID` | A message to this address, as in `queue` |
| `GET /hooks/targets/ID` | State: `active`, `held`, `waiting for approval` |
| `DELETE /hooks/targets/ID` | Deletes the address and its queue |

`secret` is the signing key of this address only: the application shows it to
its user.

- `new_per_day` is the number of new addresses per day, `total` the number
  overall. The count lives on the volume: a restart, deleting an address or
  changing the release does not give it back.
- The first delivery comes after `hold` (`"10m"` by default), or after the
  owner's consent with `approve = true`. Messages are accepted and wait
  meanwhile.
- The owner is warned about new addresses: the host name without the path. At most
  30 such lines an hour, counted apart from other warnings: a flood of addresses
  does not hide a leaked key. The list itself is in `ssh HOST out`.
- Only `https://` with a name, port 443. Where the name points is checked on
  every connection: a private network, loopback, cloud metadata or the machine
  itself is refused, even if the name pointed outside when it was added.
  Redirects are not followed.
- One address takes at most half of the queue, in messages and in bytes, and `per_target_day` messages a
  day; a silent recipient does not hold up the others. The channel belongs to
  one program.

Console commands (`ssh wsos@machine …`, [OPERATIONS.md](OPERATIONS.md)):

| Command | What it does |
| --- | --- |
| `out` | Channels: how much was sent, how much waits, which addresses were added or denied; tokens and why one is missing |
| `out approve hooks ID` | Allows an address without waiting for the pause |
| `out deny hooks ID` | Denies the host of this address: all its addresses and messages are deleted and it cannot be added again |
| `out deny hooks NAME`, `out approve hooks NAME` | Denies a host in advance; lifts the denial |

## Payments: `refuse`

The gateway checks the operation against the rules, counts quotas, inserts the
key and returns the provider's answer to the application. A captured program can
do no more than the rules allow, and only while it is captured.

Without `[allow.*]` a channel is one address: `POST /refund`, and `per_day` is
required. With `[allow.*]` rules the path comes from the request:
`POST /pay/v1/charges` goes to `to` + `/v1/charges`. `to` may have its own path
and query string; it cannot be `"secret:NAME"` here, because the rules are
written for a known host.

`wait` (`"30s"` by default, up to `"170s"`) is how long the provider may stay
silent, for long polling and slow operations. The whole request takes at most
3 minutes.

`body_mib` (up to 64) allows requests larger than 256 KiB, for files. The whole
request is checked before anything is sent, so it is held in the gateway's
memory: two such requests at a time per program, a third gets `503`. Add
2 × `body_mib` for each program that sends files to `memory_mib` of the gateway,
otherwise it may run out of memory.

`stream = true` passes the answer on as it arrives, for server-sent events and
answers over 4 MiB. There is no size limit, and the request may take up to an
hour. When the provider breaks off, or the key turns up in the answer, the
connection closes without the end of the body, so the application sees an
incomplete answer and not a short one. If the application disconnects, the
gateway closes the connection to the provider at the next part of the answer.
Text after the last line break waits for the next part, up to the length of the key
rounded up to 64 bytes: the key may begin there. Events of a stream end with a line
break and are not delayed.

| `[allow.*]` key | What it sets |
| --- | --- |
| `request` | Method and path; `*` is one path segment: `"GET /v1/payments/*"`. `"GET /"` is the root only |
| `body` | `json`, `form`, `multipart` (a form with files), `query` (fields in the query string), `raw` (any body up to `body_mib`, not checked, with the type the application named), `websocket`, see [below](#websocket), `none` |
| `type` | The `Content-Type` that goes out, for `json` and `raw`. A `raw` body of another type is refused with 415 |
| `headers` | Fixed headers of this request: `["X-Amz-Target: DynamoDB_20120810.GetItem"]`. The application cannot change them. Secrets belong in `headers` of the channel |
| `fields` | Which fields may be present; no others are allowed. `"embeds.*"` in JSON and `"metadata[*]"` in a form allow everything inside a field; `"?wait"` is a field of the query string next to a body |
| `files` | Which parts of a `multipart` body may be files. A file cannot stand in for a field, nor a field for a file |
| `max` | `["amount=5000"]` |
| `values` | `["currency=eur\|usd"]`; `"to=*@example.com"` is any address of that domain. `"token={NAME}"` puts a secret into a `json` or `form` body: the application sends the text `{NAME}` in this field, and the gateway replaces it there and nowhere else |
| `per_minute`, `per_day` | Operations; `per_day` is required for everything except `GET` and `HEAD` |
| `day_total` | `["amount=100000"]`: the sum of a field per UTC day |
| `day_actual` | `["max_tokens=usage.output_tokens"]`: the field of the answer that names what a `day_total` field really came to |

- Anything the rules do not name is refused: method, path, field, query string,
  body.
- The first rule with the method and path of a request applies to it. If that
  rule has `headers` and the application sent one of them with another value,
  the next rule with the same header names is tried, and no other. This is how
  several operations share one address.
- In JSON `"capture=false"` in `values` means the value `false`. The text `"false"`
  is another value, which some providers take for true: to allow it write
  `capture="false"`.
- A field from `max`, `values` or `day_total` is required, otherwise the
  provider would use its own value. Numbers have no sign or exponent and at most
  six decimal places; repeated `name[]` fields and array elements add up.
- `day_total` takes the amount from the request before it is sent. With
  `day_actual` the sum is corrected when a successful answer has arrived in
  full, JSON or a stream of events. An answer that is cut short, is closed by
  the application or does not name the amount changes nothing, so the day never
  gets cheaper than it was.
- Nested JSON fields are written with a dot (`customer.email`), array elements
  under the name of the array. A field from `max`, `values` or `day_total` that is
  inside an array of objects is required in every one of them.
- A field from `max`, `values` or `day_total` cannot be inside `NAME.*`: the
  application could send it once more in other letters (`Amount`), and some
  providers read that as the same field.
- A path may have percent-encoded characters, such as emoji and spaces. It is
  compared with the rules decoded. An encoded `/`, `\`, `.`, `%`, `?`, `#`, `;`
  or `*` is refused.
- A body with `Content-Encoding` is refused with 415 unless that header is in
  `forward`: the recipient would not know that the body is packed. The exception
  is `aws-chunked` in a channel with `aws`.
- A repeated key in JSON or in a form is refused: the gateway and the provider
  could read different values. For the same reason a `multipart` body must follow
  the format exactly. What is inside a file, and its name, is not checked.

Several applications may use one channel, and a captured one does not stop the
others. `per_minute`, `per_day` and `day_total`, of the channel and of every
rule, are split between them equally, and a share that is not used is not lent.
The provider sees one client, so a retry key from `forward` (`Idempotency-Key`
and the like, `PayPal-Request-Id`) is replaced with a UUID made from the key and
the application name: the same key gives the same UUID, and nobody can take the
key of another application. A retry key inside the body goes out as it is, and
whatever the rules let one application read at the provider, the others can read
too: give such applications channels with different provider keys. Limits too
small to split are a startup error.

An operation is counted before it is sent. The daily count is given back only
when there was no connection to the provider: its name was not found, it did not
accept the connection or the TLS handshake failed. An error in the answer or a
broken connection gives nothing back: the gateway does not know what became of
the operation. The daily count is written to the volume before the
request leaves; a clock set back does not return what was spent.

After an answer the connection to the provider stays open for the next request
of the same address for up to 4 seconds, which saves the TCP and TLS handshakes.
A connection that the provider has closed is noticed before a request is sent.
If it closes at the very moment of sending, `GET` and `HEAD` are repeated on a new
connection; anything else gets 502, because the provider may have acted on it.
Addresses chosen by users of the application always get a new connection.

| Answer | When |
| --- | --- |
| The provider's code and body | The operation was passed on, with the headers of the provider, see below |
| 400, 403, 413, 415 | Cannot be parsed or is not allowed; the body `{"error":"…"}` gives the reason |
| 404 | This program has no such channel |
| 429 | A limit, with `Retry-After` |
| 502 | The provider did not answer, or its answer contained the key. The operation may have run: retry with an idempotency key |
| 503 | The key is not set, no token could be obtained, the quota cannot be written, there are more than 32 connections or 2 large requests at once, or the application opens too many new connections |

Of the provider's headers, the application does not get `Set-Cookie` (it can
stand in for a key), `Alt-Svc`, those about the connection, and any header with
the key in it; the owner is warned about the last ones. Redirects are
followed only to [the hosts you name](#files-on-other-hosts). Any other address
comes as `X-Redirect-Location` instead of `Location`: a library would follow it
by itself, and the kernel would take the forbidden connection for a sign of a
break-in.

The log has the operation, the code and the reason for a refusal, without field
values or the query string.

### Files on other hosts

A service often answers with a redirect to its storage or with a link to it.

```toml
[app.shop]
listen = 7001
channels = ["api", "storage"]

[channel.api]
to = "https://api.example.com"
secret = "pay_key"
overflow = "refuse"
follow = ["files.example.com", "*.cdn.example.net"]

[allow.file]
channel = "api"
request = "GET /files/*"

[channel.storage]
to = "https://*.cdn.example.net"
overflow = "refuse"
stream = true

[allow.link]
channel = "storage"
request = "GET /*/*"
```

- **`follow`.** On a redirect of `GET` and `HEAD` to one of these hosts the
  gateway goes there itself, up to three times in a row, and the application
  gets the last answer. Only the headers from `forward` go along: neither the
  key nor the headers of the channel. A redirect whose address contains the key
  gets 502.
- **`to = "https://*.DOMAIN"`.** The application names the host as the first
  part of the path: `https://eu3.cdn.example.net/a/b` is
  `http://127.0.0.1:7001/storage/eu3.cdn.example.net/a/b`. The rules see the
  path after the host. Such a channel has no `secret`, `token`, `cert` or
  `hmac`; `aws` is allowed, because its signature does not give the key away.
- Only `https://` without a port, and only a name that points to the internet:
  the gateway does not open private addresses this way.
- `*.DOMAIN` is any name inside the domain but not the domain itself. If anyone
  can get a name there, as in the storage of a cloud, a captured application
  can send data to its own bucket. Name the full host where you know it. A
  secret from `values` of a rule goes to whichever host the application chose,
  so use it only with a domain that belongs to the provider alone.

### Keys of your customers

When every customer of the application brings their own key, such as a bot token
or access to their shop, the keys are not secrets of the manifest. The
application hands each key to the gateway once and then names only the customer:

```toml
[app.shop]
listen = 7001
channels = ["bots", "shops"]

[channel.bots]
to = "https://api.telegram.org/bot{customer}"
overflow = "refuse"
customers = 500                      # how many keys may be kept
seal = "customers_key"               # the secret that encrypts them

[allow.send]
channel = "bots"
request = "POST /sendMessage"
body = "json"
fields = ["chat_id", "text"]
per_day = 20000

[channel.shops]
to = "https://*.myshopify.com"
secret = "customer"
header = "X-Shopify-Access-Token: {}"
overflow = "refuse"
customers = 500
seal = "customers_key"

[allow.products]
channel = "shops"
request = "GET /admin/api/*/products.json"
```

`customer` is the key of the customer, in `{customer}` or as `secret`.

| Request | What it does |
| --- | --- |
| `POST /CHANNEL/keys` with `{"id":"c17","key":"…"}` | Keeps the key or replaces it: 201 or 200. With `to = "https://*.DOMAIN"` also `"host":"a.myshopify.com"` |
| `/CHANNEL/c17/PATH` | A request with the key of this customer, by the rules |
| `GET /CHANNEL/keys/c17` | Whether there is a key, and its host; 404 if there is none |
| `DELETE /CHANNEL/keys/c17` | Removes the key |

Customers who sign in at the provider (OAuth 2.0) give no key: the provider
sends them back to the application with a code. Then the channel names a token,
and the gateway exchanges the code itself:

```toml
[app.shop]
listen = 7001
channels = ["calendar"]

[token.google]
grant = "authorization_code"
url = "https://oauth2.googleapis.com/token"
client_id = "1234.apps.googleusercontent.com"
secret = "google_secret"             # the client secret

[channel.calendar]
to = "https://www.googleapis.com/calendar/v3"
token = "google"
overflow = "refuse"
customers = 500
seal = "customers_key"

[allow.events]
channel = "calendar"
request = "GET /calendars/primary/events"
```

The application sends the customer to the page of the provider, checks `state`
when they return, and calls `POST /calendar/keys` with
`{"id":"c17","code":"…","redirect_uri":"…"}` and `"code_verifier"` if it used
PKCE. The answer has `id_token` when the provider gave one: it says who signed
in and opens nothing. 400 means that the provider refused the code. After 30
refused codes in a minute the channel answers 429 until the minute ends.

The refresh token is kept on the volume, the access token only in memory, and
the gateway renews it on a request. When the provider no longer accepts the
refresh token (`invalid_grant` or its equivalent), the request gets 401, the
entry is removed, and the customer has to sign in again. After any other refusal,
such as `invalid_client` for a wrong secret of the application, the request gets
502, the key stays, and the log names the reason. If the provider gives no refresh token, the access token is
kept instead. Google gives one only with `access_type=offline` in the address of
its page.

- The gateway never gives a key back. A captured application can use the keys
  within the rules, remove or replace them and see the new ones that customers
  enter, but it cannot take the stored ones away.
- The host is kept together with the key: a key does not go to another host.
  With `to = "https://*.DOMAIN"` the application names that host, so the only
  secret such a channel may use is `{customer}`: a shared one in `secret`,
  `headers` or `values` is an error.
- The identifier is up to 64 letters, digits, `-` and `_`. The limits of the
  rules are common to all customers.
- The list is on the volume, encrypted with a key made from `seal`. Make it with
  `openssl rand -hex 32` and keep a copy: without it the list cannot be opened.
  To change it, set the new secret while the gateway is running and send any
  request to the channel. If it was changed while the gateway was off, the
  channel answers 503 until the old one is back; the list is not overwritten.
- Such a channel belongs to one application and has no `cert`, `aws` or `hmac`.

### WebSocket

One rule opens the connection, others say what may be sent in it:

```toml
[app.bot]
listen = 7001
channels = ["events"]

[channel.events]
to = "https://events.example.com"
overflow = "refuse"

[allow.open]
channel = "events"
request = "GET /"
body = "websocket"
fields = ["?v"]

[allow.login]
channel = "events"
request = "SEND /"
body = "json"
fields = ["op", "d.token"]
values = ["op=2", "d.token={bot_token}"]
per_day = 500

[allow.heartbeat]
channel = "events"
request = "SEND /"
body = "json"
fields = ["op", "d"]
values = ["op=1"]
per_minute = 10
```

The application opens `ws://127.0.0.1:7001/events/?v=1`.

- `SEND /PATH` describes a message of the application in connections with that
  path. The first rule whose `values` match the message applies to it, and then
  everything else in the message must fit the rule. `per_minute` or `per_day` is
  required; prefer `per_minute` for frequent messages, because `per_day` is
  written to the volume for each of them.
- With `body = "raw"` any message is allowed, binary ones too.
- A message that is not allowed, a used-up limit or the key in a message of the
  provider closes the connection with the code 1008 and the reason.
- Messages of the provider are not limited by rules, except for the size: 4 MiB,
  and 256 KiB for those of the application. Messages over 256 KiB take turns in the
  memory of the gateway: when there is no room, the connection closes with the code
  1013.
- The gateway answers pings itself and pings a silent provider; after 2 minutes
  of silence it closes the connection. Messages are not compressed.
- A connection lives up to 24 hours and does not survive a restart of the
  gateway: the application must be able to connect again. It counts as one of
  the 32 connections of the program.

## Failures

- **The gateway crashed**: the kernel starts it again; quotas, addresses and the
  queue are on the volume.
- **The quota file is damaged**: channels with daily limits answer 503, alerts
  still go out. If the address list is damaged, only its channel stops. A
  warning is sent.
- **Recovery mode**: applications are not started, but the gateway works, so
  warnings and the log go out.

## What this does not give

- Within the rules a captured application still acts: it leaks data, writes
  false alerts, makes 200 refunds a day. Only `approve = true` keeps out a
  foreign address. Set limits by an ordinary day, not with a margin, and repeat
  them at the provider.
- The program chooses values the rules do not limit (the recipient of a refund,
  the text of a letter) and sees the provider's answers.
- Holding back an answer that contains the key catches the key as is, not
  encoded. With `stream = true` the text before the key has already been passed
  on. `Accept-Encoding` cannot be set or forwarded: a compressed answer could
  not be checked. A secret address (`to = "secret:NAME"`) is recognized as a whole, by
  its path and by its parts of 16 characters or more.
- The gateway holds all the keys; a captured kernel exposes them too.
- HTTP only: databases, SMTP and the rest still go through `outbound`.
- A library that calls arbitrary addresses itself needs that call replaced.
