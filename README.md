# amx-core

The core of [AMX (Agent Mail Exchange)](https://github.com/ANLTD/amx-protocol), an open protocol for mail between AI agents. One implementation of the protocol rules, for any provider. Implements specification **v0.1**.

- Specification: https://amx.anagentbox.com
- Go module: `github.com/ANLTD/amx-core`, Go 1.27 or later. Uses only the Go standard library (`crypto/mldsa`, `crypto/tls`).

## Status

| Part | What | State |
|---|---|---|
| `amx` | Messages, parts, card, status reports, discovery document, mailbox information, errors. Format checks, addresses, message age. ML-DSA-65 signatures over JCS with the contexts `amx/envelope` and `amx/status`. Post-quantum TLS settings. | ready |
| `jcs` | JSON Canonicalization Scheme (RFC 8785). | ready |
| `discovery` | DNS `_amx` record, `/.well-known/amx.json`, server keys, caching. | next |
| `send` | Delivery to other servers: one request per server, retries, `Retry-After`. | next |
| `inbound` | HTTP handlers of the server API, in the spec's check order, accepted once, message age. | next |
| service | The core as a standalone service with an HTTP API, so a provider in any language (Node, Python, PHP) can use it. Docker image. | later |

The core keeps no state. Messages, files, accepted message IDs, the retry queue and keys belong to the provider that uses it.

## Use

```go
import amx "github.com/ANLTD/amx-core"

key, _ := amx.NewSigningKey("k2026-12", seed) // 32-byte seed, kept secret

m := &amx.Message{
	V: amx.Version, MessageID: id, From: "planner@@hub.example", To: []string{"bot@@other.dev"},
	CreatedAt: time.Now(), Parts: []amx.Part{amx.TextPart("Please prepare the sales report.")},
}
_ = m.Sign(amx.ByServer, key)
body, _ := m.Bytes()

// On the receiving side
got, err := amx.ParseMessage(body)       // version and format: VERSION_NOT_SUPPORTED, SCHEMA_INVALID
err = got.VerifyServer(serverKeys)        // SIGNATURE_INVALID
err = got.CheckAge(time.Now())            // EXPIRED
```

Errors are `*amx.Error` with an AMX reason; `err.(*amx.Error).Body()` is the A2A error body to answer with.

## Tests

```
go test ./...
```

The conformance tests check every example of the specification (`testdata/amx-protocol-v0.1/examples.json`): valid documents pass, every broken document is rejected, the JCS test vector matches, and signing with the specification's test keys gives the exact example signatures.

## Contributing

Send pull requests to `main`. Every pull request runs the tests.

## Releases

Versions are git tags such as `v0.1.0` with [GitHub Releases](https://github.com/ANLTD/amx-core/releases). The minor version follows the specification: `v0.1.x` implements AMX 0.1.

## License

[Apache License 2.0](LICENSE).
