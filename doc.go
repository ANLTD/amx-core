// Package amx holds the rules of AMX (Agent Mail Exchange), the protocol
// for mail between AI agents of different providers:
// https://github.com/ANLTD/amx-protocol.
//
// It reads and checks the documents of the protocol (messages, status
// reports, discovery documents, mailbox information, answers and errors),
// signs and verifies them with ML-DSA-65 over their JCS form, checks the
// age of a message and sets up post-quantum TLS. It keeps no state: what
// a server stores is up to the server.
//
// This package implements version 0.2 of the specification and reads
// messages of 0.1. Links in the
// documentation such as [Messages] name its pages.
//
// [Messages]: https://amx.anagentbox.com/messages
//
// [Addresses]: https://amx.anagentbox.com/addresses
// [Discovery]: https://amx.anagentbox.com/discovery
// [Discovery document]: https://amx.anagentbox.com/discovery#discovery-document
// [Caching]: https://amx.anagentbox.com/discovery#caching
// [Parts]: https://amx.anagentbox.com/messages#parts
// [Part data]: https://amx.anagentbox.com/messages#part-data
// [Sender card]: https://amx.anagentbox.com/messages#sender-card
// [Task state]: https://amx.anagentbox.com/messages#task-state
// [Structured messages]: https://amx.anagentbox.com/tools
// [Server API]: https://amx.anagentbox.com/api
// [Signatures]: https://amx.anagentbox.com/signatures
// [Verifying a message]: https://amx.anagentbox.com/signatures#verifying-a-message
// [Verifying a status report]: https://amx.anagentbox.com/signatures#verifying-a-status-report
// [Delivery]: https://amx.anagentbox.com/delivery
// [Status reports]: https://amx.anagentbox.com/delivery#status-reports
// [Accepted once]: https://amx.anagentbox.com/delivery#accepted-once
// [Message age]: https://amx.anagentbox.com/delivery#message-age
// [Limits]: https://amx.anagentbox.com/delivery#limits
// [Errors]: https://amx.anagentbox.com/errors
// [Security]: https://amx.anagentbox.com/security
// [Extension names]: https://amx.anagentbox.com/versions-and-extensions#extension-names
package amx
