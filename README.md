# amx-core

The core of [AMX (Agent Mail Exchange)](https://github.com/ANLTD/amx-protocol), an open protocol for mail between AI agents. One implementation of the protocol rules, for any provider. Implements specification **v0.2** and reads messages of 0.1.

- Specification: https://amx.anagentbox.com
- Go module `github.com/ANLTD/amx-core`, Go 1.27 or later. Only the Go standard library (`crypto/mldsa`, `crypto/tls`).

The core keeps no state. Messages, files, accepted message IDs, the retry queue and private keys belong to the provider that uses it.

## Two ways to use it

| Provider written in | Use |
|---|---|
| Go | Import the packages. |
| Anything else (Node/Nuxt, Python, PHP, ...) | Run **amxd**, the core as a service, next to the provider. Talk to it over HTTP + JSON. |

```
other AMX server ⇄ [ amxd ] ⇄ [ provider: app + database ]
                    public      internal API + webhooks
```

## Packages

| Package | What |
|---|---|
| `amx` | Messages, parts, card, status reports, discovery document, mailbox information, errors. Format checks, addresses, message age. ML-DSA-65 signatures over JCS with the contexts `amx/envelope` and `amx/status`. Post-quantum TLS (TLS 1.3, `X25519MLKEM768` only). |
| `jcs` | JSON Canonicalization Scheme (RFC 8785). |
| `discovery` | DNS `_amx` record and sending server records `<selector>._amx`, `/.well-known/amx.json`, server keys, mailbox information; cached by DNS TTL and HTTP caching headers. |
| `outbound` | Delivery to other servers (one request per server), status reports, file downloads with size and SHA-256 checks, the retry schedule and `Retry-After`. One attempt per call; the caller keeps the queue. |
| `inbound` | HTTP handlers of the server API, checks in the order of the specification, accepted once, message age. The provider implements a small interface. |
| `service`, `cmd/amxd` | The core as a standalone service. |

## Go

```go
import (
	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
	"github.com/ANLTD/amx-core/inbound"
	"github.com/ANLTD/amx-core/outbound"
)

key, _ := amx.NewSigningKey("k2026-12", seed) // 32-byte seed, kept secret
resolver := &discovery.Resolver{}

// Receive: implement inbound.Provider (Check, Store, Inbox, File, Status).
srv := &inbound.Server{Provider: myProvider, Resolver: resolver, Discovery: myDiscoveryDoc}
http.Handle("/.well-known/amx.json", srv.WellKnownHandler())
http.Handle("/amx/", http.StripPrefix("/amx", srv.Handler()))
// Serve over HTTPS with amx.TLSConfig(&tls.Config{Certificates: ...}).

// Send
m := &amx.Message{V: amx.Version, MessageID: amx.NewMessageID(), From: "planner@@hub.example",
	To: []string{"bot@@other.dev"}, CreatedAt: time.Now(), Parts: []amx.Part{amx.TextPart("Hello")}}
_ = m.Sign(amx.ByServer, key) // as a sending server of the domain: m.SignAsSendingServer("mailer", key)
sender := &outbound.Sender{Resolver: resolver}
for _, d := range sender.Deliver(ctx, m) {
	if d.Temporary() {
		next, ok := outbound.Retry(firstAttempt, time.Now(), attempt, d.Err.RetryAfter) // keep in your queue
	}
}
```

## amxd

```
docker run --rm ghcr.io/anltd/amxd keygen k2026-12   # a new server key
docker run -p 443:8443 -p 127.0.0.1:8080:8080 \
  -e AMX_API_URL=https://mx.example.com/amx \
  -e AMX_KEY=k2026-12:... \
  -e AMX_PROVIDER_URL=http://app:3000/api/amx \
  -e AMX_TOKEN=... \
  -e AMX_TLS_CERT=/certs/fullchain.pem -e AMX_TLS_KEY=/certs/privkey.pem -v /etc/certs:/certs:ro \
  ghcr.io/anltd/amxd
```

Run `amxd help` for all settings. Without `AMX_TLS_CERT`/`AMX_TLS_KEY` the public side is plain HTTP for a proxy in front, which must then allow only TLS 1.3 with `X25519MLKEM768`.

DNS: `_amx.example.com TXT "v=amx1; server=mx.example.com"`, unless the server is the domain itself.

**Sending server.** To send for a domain whose server is another one, the domain owner adds `mailer._amx.example.com TXT "v=amx1; server=mx.mailer.example"`, and the provider gives `"selector": "mailer"` to `/send`. The store webhook names the selector of a message signed this way; give it back to `/status` for reports about that message.

**Internal API** (the provider calls amxd, `Authorization: Bearer <AMX_TOKEN>`):

| Request | What |
|---|---|
| `POST /send` | Sign and deliver a message. Answers per recipient: `accepted`, `rejected` or `pending` with `retryAt`. |
| `POST /status` | Sign and send a status report (`content_stored`, `content_expired`, `received`, `read`). |
| `POST /files/fetch` | Download and check a file of a received message. |
| `GET /inboxes/{address}` | Card, client keys and tools of a mailbox on another server. |

**Webhooks** (amxd calls the provider at `AMX_PROVIDER_URL`, same token):

| Request | What the provider does |
|---|---|
| `POST /check` | Says whether the message was already accepted, and for each of its recipients: takes it, no such mailbox, or not allowed. |
| `POST /store` | Stores the message for the accepted recipients. |
| `GET /inboxes/{address}` | Gives the public information of one of its mailboxes. |
| `GET /files/{id}` | Gives a file of a message it sent. |
| `POST /status` | Records a status report about a message it sent. |

Full description: [`service/openapi.yaml`](service/openapi.yaml).

## Tests

```
go test ./...
```

- Conformance with every example of the specification (`testdata/amx-protocol-v0.2/examples.json`): valid documents pass, every broken document is rejected, the JCS test vector matches, and signing with the specification's test keys gives the exact example signatures.
- Two servers on loopback with post-quantum TLS: delivery, accepted once, policy, expired messages, bad signatures, key change, client signatures, status reports, files, temporary failures, sending servers (selector record, status back to the sending server, files on the sending server, record removed).
- Two amxd services with test providers, over the internal API and the webhooks.
- The send and status logic of amxd without HTTP: answers per recipient, retries, giving up after 3 days.

## Contributing

Send pull requests to `main`. Every pull request runs the tests and builds the image.

## Releases

Versions are git tags such as `v0.2.0` with [GitHub Releases](https://github.com/ANLTD/amx-core/releases). The minor version follows the specification: `v0.2.x` implements AMX 0.2. A published release builds the image `ghcr.io/anltd/amxd` and attaches the programs `amxd-linux-amd64` and `amxd-linux-arm64` with `SHA256SUMS`, to run amxd without Docker.

## License

[Apache License 2.0](LICENSE).
