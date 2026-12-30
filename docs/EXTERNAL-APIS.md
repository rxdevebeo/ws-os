# Calling external APIs: bots, messengers, services with a key

An application on WS-OS calls Telegram, Discord, a mail service or any other
HTTP API through `wsos-out`, a separate program on the same machine. The
application sends a plain HTTP request to a local port. `wsos-out` checks it
against your rules, adds the key and passes on the answer.

The application never has the key. If it is captured, the attacker cannot take
the token away, and can only do what the rules allow while the application is
captured.

All keys, limits and answers are described in
[EGRESS.md](technical/EGRESS.md).

## Setting it up

In the manifest, only the gateway gets the secrets and the way out:

```toml
volume = true

[program.bot]
command = ["/bin/bun", "/app/bot.js"]
profile = "bun"
port = 3000
outbound = ["127.0.0.1:7001"]        # the gateway only

[program.out]
command = ["/bin/wsos-out", "/app/out.toml"]
profile = "wsos"
listen = ["7001"]
memory_mib = 64
secrets = ["telegram_token", "discord_token"]
outbound = ["dns", "api.telegram.org:443", "discord.com:443"]
```

The rules are in `out.toml`, next to the application code. They are signed with
the release, so the application cannot change them. A deployment shows their changed
lines before it signs, and a [code-only key](DEPLOY.md#what-a-code-only-key-cannot-change)
cannot change them.

With `profile = "wsos"` the gateway gets no executable memory. `profile = "bun"` from
older manifests also works, but allows it: change the line.

## Where the service expects its key

| The service wants | In the channel |
| --- | --- |
| `Authorization: Bearer KEY` | `secret = "NAME"` |
| Another header or prefix | `secret = "NAME"` and `header = "Authorization: Bot {}"` |
| Several headers with keys | `headers = ["X-Api-Key: {KEY_NAME}", "X-App-Key: {APP_NAME}"]` |
| The key in the path | `to = "https://api.example.com/bot{NAME}"` |
| The key in the query string | `to = "https://api.example.com/v1?key={NAME}"` |
| A short-lived token (OAuth 2.0) | `token = "NAME"` and `[token.NAME]`, [see below](#example-a-service-with-oauth-20) |
| Every request signed for AWS (S3, SES, SNS) | `aws = "NAME"` and `[aws.NAME]`, [see below](#example-files-in-s3) |
| A client certificate (banks, some payment systems) | `cert = "NAME"`, the secret holds the certificate and its key in PEM: `cat cert.pem key.pem \| ssh HOST secret set out NAME` |
| Every request signed with HMAC or a private key (exchanges, banks, payment systems) | `hmac = "NAME"` and `[hmac.NAME]`, [see EGRESS.md](technical/EGRESS.md#signatures-hmac-and-private-keys) |
| A token you sign with your own private key (App Store Connect) | `token = "NAME"` and `grant = "jwt"`, [see EGRESS.md](technical/EGRESS.md#tokens-the-gateway-makes-jwt) |
| The key inside a JSON or form body | `values = ["token={NAME}"]` in `[allow.*]`; the application sends the text `{NAME}` |
| Your customers sign in at the service (OAuth 2.0) | `grant = "authorization_code"` and `customers`, [see EGRESS.md](technical/EGRESS.md#keys-of-your-customers) |
| Every customer of yours brings their own key | `customers = 500` and `{customer}`, [see EGRESS.md](technical/EGRESS.md#keys-of-your-customers) |
| The whole address is a secret (an incoming webhook) | `to = "secret:NAME"`, without `[allow.*]` rules |

`{NAME}` is a name from `secrets` of the gateway. The host name is always
visible in the rules: a secret cannot stand there. `headers` also sets headers
without a key, such as an API version or a `User-Agent`.

## Example: a Telegram bot

Telegram expects the token in the path. The secret `telegram_token` is the token
as BotFather gave it.

```toml
[app.bot]
listen = 7001
channels = ["telegram"]

[channel.telegram]
to = "https://api.telegram.org/bot{telegram_token}"
overflow = "refuse"                  # the application gets Telegram's answer
wait = "60s"                         # for long polling

[allow.updates]
channel = "telegram"
request = "GET /getUpdates"
body = "query"
fields = ["offset", "limit", "timeout", "allowed_updates"]

[allow.send]
channel = "telegram"
request = "POST /sendMessage"
body = "json"
fields = ["chat_id", "text", "parse_mode", "reply_markup.inline_keyboard.text", "reply_markup.inline_keyboard.callback_data"]
per_minute = 600
per_day = 20000
```

```js
await fetch("http://127.0.0.1:7001/telegram/sendMessage", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ chat_id, text: "Hello" }),
});
```

- **Receiving messages.** With a webhook, Telegram calls your domain and the
  gateway is needed only for replies. Call `setWebhook` once from your own
  computer, with a `secret_token`, and check that value in the application. With
  long polling, keep `timeout` of `getUpdates` below `wait` of the channel.
- **A bot that writes only to you.** Add `values = ["chat_id=123456"]` to
  `[allow.send]`: a captured application cannot write to anyone else.
- **Mini Apps and the Login Widget.** Telegram signs the data of the user with
  the bot token, which the application does not have. Add `verify = ["webapp"]`
  to `[app.NAME]` and this section, then send `initData` as it came:

  ```toml
  [verify.webapp]
  secret = "telegram_token"
  scheme = "telegram-mini-app"         # or "telegram-login"
  ```

  ```js
  const r = await fetch("http://127.0.0.1:7001/verify/webapp", {
    method: "POST",
    body: initData,
  });
  if (r.status !== 200) return new Response("bad signature", { status: 403 });
  ```

- **Downloading files.** Add a second channel with
  `to = "https://api.telegram.org/file/bot{telegram_token}"` and a rule
  `GET /*/*`. An answer is at most 4 MiB; `stream = true` removes this limit.

- **Sending files.** Set `body_mib = 20` in the channel and add a rule for a
  form with a file:

  ```toml
  [allow.document]
  channel = "telegram"
  request = "POST /sendDocument"
  body = "multipart"
  fields = ["chat_id", "caption"]
  files = ["document"]
  per_day = 500
  ```

  The gateway holds the file in memory while it checks the request: add
  2 × `body_mib` to its `memory_mib`.

## Example: a Discord bot

Discord takes the token in a header with the prefix `Bot` and asks for its own
form of `User-Agent`.

```toml
[app.bot]
listen = 7001
channels = ["discord"]

[channel.discord]
to = "https://discord.com/api/v10"
secret = "discord_token"
header = "Authorization: Bot {}"
headers = ["User-Agent: DiscordBot (https://example.com, 1.0)"]
overflow = "refuse"

[allow.message]
channel = "discord"
request = "POST /channels/*/messages"
body = "json"
fields = ["content", "embeds.*", "allowed_mentions.parse"]
per_minute = 120
per_day = 10000

[allow.reaction]
channel = "discord"
request = "PUT /channels/*/messages/*/reactions/*/@me"
per_day = 10000
```

`embeds.*` allows everything inside `embeds`.

The application calls `POST http://127.0.0.1:7001/discord/channels/ID/messages`.

This covers sending. To receive slash commands and button presses, give Discord
an interactions endpoint URL on your domain. Events that come only through the
Discord Gateway, such as ordinary chat messages, need a WebSocket. Discord wants
the token inside the first message, so the gateway puts it there:

```toml
[app.bot]
listen = 7001
channels = ["events"]

[channel.events]
to = "https://*.discord.gg"          # https, not wss
overflow = "refuse"

[allow.open]
channel = "events"
request = "GET /"
body = "websocket"
fields = ["?v", "?encoding"]
values = ["?encoding=json"]

[allow.identify]
channel = "events"
request = "SEND /"
body = "json"
fields = ["op", "d.token", "d.intents", "d.properties.*"]
values = ["op=2", "d.token={discord_token}"]
per_day = 900

[allow.resume]
channel = "events"
request = "SEND /"
body = "json"
fields = ["op", "d.token", "d.session_id", "d.seq"]
values = ["op=6", "d.token={discord_token}"]
per_day = 900

[allow.heartbeat]
channel = "events"
request = "SEND /"
body = "json"
fields = ["op", "d"]
values = ["op=1"]
per_minute = 10
```

- Connect to `ws://127.0.0.1:7001/events/gateway.discord.gg/?v=10&encoding=json`
  and write the text `{discord_token}` where the token should be.
- After a disconnect, take the host from `resume_gateway_url`, connect to
  `ws://127.0.0.1:7001/events/HOST/?v=10&encoding=json` and send `resume`.
- A library that takes the address of the gateway from Discord itself will not
  work without changing that address.
- Leave `compress` out: a packed message cannot be checked for the key.

## Example: a language model

Such services send the answer piece by piece (server-sent events).
`stream = true` passes the pieces on as they arrive:

```toml
[app.bot]
listen = 7001
channels = ["llm"]

[channel.llm]
to = "https://api.llm.example"
secret = "llm_key"
overflow = "refuse"
stream = true
wait = "120s"                        # the model may think before it answers

[allow.chat]
channel = "llm"
request = "POST /v1/chat"
body = "json"
fields = ["model", "stream", "max_tokens", "messages.role", "messages.content"]
values = ["model=small-model"]
max = ["max_tokens=2000"]
per_minute = 60
per_day = 5000
day_total = ["max_tokens=2000000"]
day_actual = ["max_tokens=usage.output_tokens"]
```

`values`, `max` and `day_total` keep a captured application from running up the
bill: it cannot switch to an expensive model or ask for more tokens a day than
you allowed. A request takes all of its `max_tokens` from the day, and
`day_actual` gives back what the answer did not use. Write there the field where
your provider names it: `usage.output_tokens`, `usage.completion_tokens` or
another. Some providers send it in a stream only when asked, for example with
`stream_options.include_usage`. If the answer does not name it, the full
`max_tokens` stays counted. The tokens of the prompt are not counted, so set a
spending limit at the provider too.

One application can have 32 requests in progress at once.

## Example: a service with OAuth 2.0

Google, Microsoft and many others want a token that works for about an hour.
`wsos-out` gets it and renews it, and the application sends ordinary requests.

Google, with a service account. The secret is the JSON key file as it was
downloaded: `ssh HOST secret set out google_key < key.json`.

```toml
[app.bot]
listen = 7001
channels = ["sheets"]

[token.google]
grant = "service_account"
url = "https://oauth2.googleapis.com/token"
secret = "google_key"
scope = "https://www.googleapis.com/auth/spreadsheets.readonly"

[channel.sheets]
to = "https://sheets.googleapis.com/v4"
token = "google"
overflow = "refuse"

[allow.read]
channel = "sheets"
request = "GET /spreadsheets/*/values/*"
```

Microsoft, with a client secret:

```toml
[app.bot]
listen = 7001
channels = ["graph"]

[token.microsoft]
grant = "client_credentials"
url = "https://login.microsoftonline.com/TENANT_ID/oauth2/v2.0/token"
client_id = "CLIENT_ID"
secret = "graph_secret"
scope = "https://graph.microsoft.com/.default"

[channel.graph]
to = "https://graph.microsoft.com/v1.0"
token = "microsoft"
overflow = "refuse"

[allow.users]
channel = "graph"
request = "GET /users/*"
```

A mailbox or a calendar of one person, where the service gives access only
after that person has signed in. Sign in once on your own computer, by the
service's guide for command-line applications, and save the refresh token as a
secret. The gateway renews access from then on:

```toml
[app.bot]
listen = 7001
channels = ["calendar"]

[token.owner]
grant = "refresh_token"
url = "https://oauth2.googleapis.com/token"
client_id = "CLIENT_ID"
client_secret = "google_client"
secret = "google_refresh"            # the refresh token

[channel.calendar]
to = "https://www.googleapis.com/calendar/v3"
token = "owner"
overflow = "refuse"

[allow.events]
channel = "calendar"
request = "GET /calendars/primary/events"
```

- Add both hosts to `outbound` of the gateway: the one that issues tokens and
  the API itself.
- Other services may need `client_auth = "basic"` or an extra field, such as
  `params = ["audience=https://api.example.com/"]`.
- If the application gets `503`, the reason is in the log and in the answer to
  `ssh HOST out`.

## Example: files in S3

AWS wants every request signed. `wsos-out` signs it, and the application uploads
a file with one ordinary request. The same works for storage that is compatible
with S3: put its address in `to` and the region it names in `region`.

```toml
[app.bot]
listen = 7001
channels = ["s3"]

[aws.main]
key_id = "AKIAEXAMPLE"               # not a secret
secret = "aws_secret"                # the secret access key
region = "eu-central-1"
service = "s3"

[channel.s3]
to = "https://my-bucket.s3.eu-central-1.amazonaws.com"
aws = "main"
overflow = "refuse"
stream = true                        # downloads over 4 MiB
body_mib = 20                        # uploads up to 20 MiB

[allow.upload]
channel = "s3"
request = "PUT /photos/*"
body = "raw"
type = "image/jpeg"
headers = ["If-None-Match: *"]       # do not overwrite files
per_day = 5000

[allow.download]
channel = "s3"
request = "GET /photos/*"

[allow.list]
channel = "s3"
request = "GET /"
body = "query"
fields = ["list-type", "prefix", "continuation-token", "max-keys"]
values = ["list-type=2"]
```

```js
await fetch(`http://127.0.0.1:7001/s3/photos/${id}.jpg`, {
  method: "PUT",
  headers: { "Content-Type": "image/jpeg" },
  body: file,
});
```

- A captured application cannot delete anything: there is no rule for `DELETE`.
  It cannot overwrite a file either: with `If-None-Match: *` S3 answers `412`
  when the name is taken. Not every compatible storage knows this header: check
  yours by uploading the same name twice, or turn on versioning.
- With `type` the application cannot store a web page under the name of a
  picture. Leave it out if it uploads files of different types.
- `*` is one part of the path. Files in nested folders need a rule for each
  depth: `PUT /photos/*/*`. Use letters, digits and `-_.~@:!` in names.
- Plain requests are enough, but the AWS SDK works too, see
  [below](#the-aws-sdk).
- Give the key the narrowest policy in AWS too: this bucket and these actions
  only.
- On an EC2 machine you do not need a key at all: give the machine a role and
  write `role = "ec2"` instead of `key_id` and `secret`. Only the gateway needs
  `169.254.169.254:80` in `outbound`; never give it to the application.

### The AWS SDK

Point the SDK at the gateway and give it any key: the gateway drops its
signature, takes the file out of the SDK's own wrapping and signs the request
again.

```js
const s3 = new S3Client({
  endpoint: "http://127.0.0.1:7001/s3",
  forcePathStyle: true,
  region: "eu-central-1",
  credentials: { accessKeyId: "none", secretAccessKey: "none" },
});
```

- The SDK puts the bucket in the path, so the bucket moves from `to` to the
  rules: `to = "https://s3.eu-central-1.amazonaws.com"` and
  `request = "PUT /my-bucket/photos/*"`.
- The SDK for JavaScript adds the name of the operation to the address. Allow it:
  `fields = ["?x-id"]` in a rule with `body = "raw"`, `body = "query"` with
  `fields = ["x-id"]` in a rule for `GET`.
- Only headers from `forward` go further. An option of the SDK that becomes a
  header (`Metadata`, `CacheControl`) has no effect until that header is there.
- Links signed by the SDK (`getSignedUrl`) do not work: they carry the signature
  of the key you gave it.
- Large files that the SDK uploads in parts need rules for the requests of a
  multipart upload. It is simpler to raise `body_mib` and send one request.

## Example: DynamoDB

All DynamoDB operations go to one address, and the header `X-Amz-Target` names
the operation. Put it in the rule, one rule for each operation:

```toml
[app.bot]
listen = 7001
channels = ["db"]

[aws.db]
key_id = "AKIAEXAMPLE"
secret = "aws_secret"
region = "eu-central-1"
service = "dynamodb"

[channel.db]
to = "https://dynamodb.eu-central-1.amazonaws.com"
aws = "db"
overflow = "refuse"

[allow.get]
channel = "db"
request = "POST /"
headers = ["X-Amz-Target: DynamoDB_20120810.GetItem"]
body = "json"
type = "application/x-amz-json-1.0"
fields = ["TableName", "Key.id.S"]
values = ["TableName=orders"]
per_day = 100000

[allow.put]
channel = "db"
request = "POST /"
headers = ["X-Amz-Target: DynamoDB_20120810.PutItem"]
body = "json"
type = "application/x-amz-json-1.0"
fields = ["TableName", "Item.id.S", "Item.total.N"]
values = ["TableName=orders"]
per_day = 10000
```

The application sends its request to `http://127.0.0.1:7001/db/` with the same
`X-Amz-Target`: it selects the rule. Any other operation is refused. Within the
rules a captured application can still read and write rows of this table.

## Sending many messages

With `overflow = "queue"` the application gets `202` at once, and the message
waits on the volume until it is delivered:

```toml
[app.bot]
listen = 7001
channels = ["news"]

[channel.news]
to = "https://api.telegram.org/bot{telegram_token}/sendMessage"
overflow = "queue"
per_minute = 1200
final = ["403"]                      # the user blocked the bot: do not retry
```

The application posts the body to `http://127.0.0.1:7001/news`.

- **`final`** names the codes after which a retry is useless for this service.
  Without it, 403 is retried until `keep` runs out, and several such answers in
  a row slow down the whole channel.
- Delivery is at least once: after a broken connection a message may arrive
  twice, unless the service recognizes `Idempotency-Key`.
- The application does not see the service's answer. When it needs one, for
  example a message id, use `refuse`.

## Headers of the answer

The application gets the code, the body and the headers of the answer: `ETag`,
`Link`, `X-RateLimit-*` and the rest. It does not get `Set-Cookie`, and any
header that contains the key is dropped. If your key goes in the query string,
the links to the next page often contain it: take the page number from the body
instead.

The gateway does not follow redirects. Their address is in the header
`X-Redirect-Location`; the application cannot go there unless a channel leads
to that host.

## Using a client library

A library works if it lets you change the address of the API. Give it the
address of the channel and any non-empty string instead of the token.

For Telegram libraries, changing only the host is not enough: they add
`/bot<token>/` to the path themselves, and the gateway already does that.
Override the whole address:

```js
// grammY
const bot = new Bot("unused", {
  client: { buildUrl: (_root, _token, method) => `http://127.0.0.1:7001/telegram/${method}` },
});
```

```python
# aiogram
TelegramAPIServer(
    base="http://127.0.0.1:7001/telegram/{method}",
    file="http://127.0.0.1:7001/telegram-files/{path}",
)
```

Every method the library calls needs a rule, including the ones it calls at
start, such as `getMe`. The rule must match how the library sends the request:
many send `POST` with JSON even for `getUpdates`, and then the rule is
`POST /getUpdates` with `body = "json"` and a `per_day`. A refusal is written to
the log with its reason.

## What does not work yet

- **Long-lived connections other than WebSocket**, and gRPC. Services that take
  only HTTP/2, such as Apple push, [work](technical/EGRESS.md#rules) with
  `http2 = true`.
- **Uploads over 64 MiB**, also in parts. Where the service accepts a link to a
  file, send the link.
- **Links to any address on the internet.** Redirects and links work for
  [the hosts you name](technical/EGRESS.md#files-on-other-hosts).
- **Incoming signatures made of the address and sorted fields** (Twilio) or
  with a public key. The gateway checks
  [an HMAC of the body](technical/EGRESS.md#incoming-signatures-verify).

## What has been checked

The rules on this page are parsed by the unit tests of `wsos-out`. The tests also
check, against a local server, keys in the path, the query string and headers,
`final`, `wait`, `stream`, forms with files, all three ways to get a token,
tokens and signatures with a private key, the AWS and HMAC signatures, incoming
signatures, redirects, fixed headers, a client certificate, HTTP/2 and messages
of a WebSocket. Not checked: the real services (Telegram, Discord,
Google, Microsoft, AWS and roles of its machines, language model providers) and the
libraries named above. For the AWS SDK only the format of its requests is
checked, not the SDK itself.
