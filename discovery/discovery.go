// Package discovery finds the AMX server of a domain and reads what it
// publishes: the DNS record _amx.<domain> and the records of sending
// servers <selector>._amx.<domain>, the discovery document
// /.well-known/amx.json with the server keys, and mailbox information
// (GET /inboxes/{address}). Results are cached as the specification says:
// DNS answers for their TTL, documents by their HTTP caching headers.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	amx "github.com/ANLTD/amx-core"
)

// Resolver finds servers and caches what it reads. The zero value is
// ready to use; it is safe for concurrent use.
type Resolver struct {
	// LookupTXT reads the TXT records of a name. Default: the system
	// resolver. It must return an error with IsNotFound for a name
	// without records (as *net.DNSError does).
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	// Client makes the HTTPS requests. Default: amx.NewHTTPClient(nil),
	// with post-quantum TLS.
	Client *http.Client
	// DNSTTL is how long a DNS answer is kept. The system resolver does
	// not report TTLs, so this is a fixed time. Default 5 minutes.
	DNSTTL time.Duration
	// DefaultTTL is how long a document without HTTP caching headers is
	// kept. Default 1 hour for discovery documents; mailbox information
	// is kept at most InboxTTL.
	DefaultTTL time.Duration
	// InboxTTL is the longest time mailbox information is kept. Default 5
	// minutes.
	InboxTTL time.Duration
	// MinRefetch is the shortest time between two forced fetches of one
	// document (Refresh), so that messages with unknown key IDs cannot
	// make the resolver fetch a document for every message. Default 1
	// minute.
	MinRefetch time.Duration
	// Now is the clock. Default time.Now.
	Now func() time.Time

	once    sync.Once
	mu      sync.Mutex
	hosts   map[string]cached[string]
	servers map[string]cached[*Server]
	inboxes map[string]cached[*amx.InboxInfo]
}

type cached[T any] struct {
	value   T
	expires time.Time
	fetched time.Time
}

// Server is the AMX server of a domain.
type Server struct {
	// Host is the host name of the server.
	Host string
	// Doc is its discovery document.
	Doc *amx.Discovery
	// Keys are the server keys of Doc, decoded.
	Keys []amx.PublicKey
}

// Error is a discovery failure. Temporary failures (network, DNS
// timeouts, HTTP 5xx and 429) may succeed later.
type Error struct {
	Domain    string
	Temporary bool
	Err       error
}

func (e *Error) Error() string { return "discovery for " + e.Domain + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// IsTemporary reports whether err is a temporary discovery failure or a
// network error.
func IsTemporary(err error) bool {
	var de *Error
	if errors.As(err, &de) {
		return de.Temporary
	}
	var ne net.Error
	return errors.As(err, &ne)
}

const (
	wellKnownPath = "/.well-known/amx.json"
	maxDocBytes   = 256 << 10
)

func (r *Resolver) init() {
	r.once.Do(func() {
		if r.LookupTXT == nil {
			r.LookupTXT = net.DefaultResolver.LookupTXT
		}
		if r.Client == nil {
			r.Client = amx.NewHTTPClient(nil)
		}
		if r.DNSTTL == 0 {
			r.DNSTTL = 5 * time.Minute
		}
		if r.DefaultTTL == 0 {
			r.DefaultTTL = time.Hour
		}
		if r.InboxTTL == 0 {
			r.InboxTTL = 5 * time.Minute
		}
		if r.MinRefetch == 0 {
			r.MinRefetch = time.Minute
		}
		if r.Now == nil {
			r.Now = time.Now
		}
		r.hosts = map[string]cached[string]{}
		r.servers = map[string]cached[*Server]{}
		r.inboxes = map[string]cached[*amx.InboxInfo]{}
	})
}

// Host returns the host name of the AMX server of domain: the server tag
// of the one _amx record that starts with v=amx1, or the domain itself
// when there is no such record (spec: Discovery, DNS record).
func (r *Resolver) Host(ctx context.Context, domain string) (string, error) {
	return r.SenderHost(ctx, domain, "")
}

// ErrNoSendingServer is in the chain of the error SenderHost returns when
// <selector>._amx.<domain> has no valid record. It is not temporary.
var ErrNoSendingServer = errors.New("no sending server record")

// SenderHost returns the host name of the server that signs for domain
// with selector: the sending server of the record <selector>._amx.<domain>
// (spec: Sending servers), or with selector "" the server of the domain
// (Host). A selector without a valid record names no server: the error
// wraps ErrNoSendingServer.
func (r *Resolver) SenderHost(ctx context.Context, domain, selector string) (string, error) {
	r.init()
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if err := amx.CheckDomain(domain); err != nil {
		return "", &Error{Domain: domain, Err: err}
	}
	name := "_amx." + domain
	if selector != "" {
		if err := amx.CheckSelector(selector); err != nil {
			return "", &Error{Domain: domain, Err: err}
		}
		name = selector + "." + name
	}
	now := r.Now()
	r.mu.Lock()
	c, ok := r.hosts[name]
	r.mu.Unlock()
	if ok && now.Before(c.expires) {
		return hostResult(c.value, domain, name)
	}
	records, err := r.LookupTXT(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			return "", &Error{Domain: domain, Temporary: true, Err: err}
		}
		records = nil
	}
	host := ParseRecords(records)
	if host == "" && selector == "" {
		host = domain
	}
	r.mu.Lock()
	r.hosts[name] = cached[string]{value: host, expires: now.Add(r.DNSTTL), fetched: now}
	r.mu.Unlock()
	return hostResult(host, domain, name)
}

func hostResult(host, domain, name string) (string, error) {
	if host == "" {
		return "", &Error{Domain: domain, Err: fmt.Errorf("%w %s", ErrNoSendingServer, name)}
	}
	return host, nil
}

// ParseRecords returns the server named by the TXT records of _amx.<domain>,
// or "" if not exactly one record starts with v=amx1 or that record names
// no valid server.
func ParseRecords(records []string) string {
	var server string
	n := 0
	for _, rec := range records {
		tags := strings.Split(rec, ";")
		if strings.TrimSpace(tags[0]) != "v=amx1" {
			continue
		}
		n++
		server = ""
		for _, t := range tags[1:] {
			k, v, _ := strings.Cut(t, "=")
			if strings.TrimSpace(k) == "server" {
				server = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
			}
		}
	}
	if n != 1 || amx.CheckDomain(server) != nil {
		return ""
	}
	return server
}

// Lookup returns the server of domain with its discovery document, from
// the cache when it is fresh.
func (r *Resolver) Lookup(ctx context.Context, domain string) (*Server, error) {
	return r.lookup(ctx, domain, "", false)
}

// Refresh fetches the discovery document of domain's server again, unless
// it was fetched less than MinRefetch ago. A server calls it once when a
// signature names a key that is not in the cached document (spec: Caching).
func (r *Resolver) Refresh(ctx context.Context, domain string) (*Server, error) {
	return r.lookup(ctx, domain, "", true)
}

// Sender returns the server that signs for domain with selector, with its
// discovery document: the sending server of <selector>._amx.<domain>, or
// with selector "" the server of the domain (Lookup). The selector is the
// one the server signature of a message names (amx.Message.ServerSelector).
// With force, the document is fetched again as with Refresh.
func (r *Resolver) Sender(ctx context.Context, domain, selector string, force bool) (*Server, error) {
	return r.lookup(ctx, domain, selector, force)
}

func (r *Resolver) lookup(ctx context.Context, domain, selector string, force bool) (*Server, error) {
	host, err := r.SenderHost(ctx, domain, selector)
	if err != nil {
		return nil, err
	}
	now := r.Now()
	r.mu.Lock()
	c, ok := r.servers[host]
	r.mu.Unlock()
	if ok && now.Before(c.expires) && (!force || now.Sub(c.fetched) < r.MinRefetch) {
		return c.value, nil
	}
	var doc amx.Discovery
	ttl, err := r.get(ctx, "https://"+host+wellKnownPath, domain, func(b []byte) error {
		d, err := amx.ParseDiscovery(b)
		if err == nil {
			doc = *d
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	keys, err := doc.PublicKeys()
	if err != nil {
		return nil, &Error{Domain: domain, Err: err}
	}
	s := &Server{Host: host, Doc: &doc, Keys: keys}
	r.mu.Lock()
	r.servers[host] = cached[*Server]{value: s, expires: now.Add(ttl), fetched: now}
	r.mu.Unlock()
	return s, nil
}

// Inbox returns the public information of a mailbox on another server:
// GET {api}/inboxes/{address}. A mailbox that does not exist gives an
// *amx.Error with UNKNOWN_RECIPIENT. With force, the information is
// fetched again (at most once per MinRefetch), for a client signature
// with an unknown key.
func (r *Resolver) Inbox(ctx context.Context, address string, force bool) (*amx.InboxInfo, error) {
	return r.SenderInbox(ctx, address, "", force)
}

// SenderInbox is Inbox asked from the server that signs for the address
// with selector (see Sender). It gives the client keys of a message signed
// by a sending server (spec: Verifying a message, step 4).
func (r *Resolver) SenderInbox(ctx context.Context, address, selector string, force bool) (*amx.InboxInfo, error) {
	a, err := amx.ParseAddress(address)
	if err != nil {
		return nil, amx.Errorf(amx.ReasonSchemaInvalid, "invalid address %q: %v", address, err)
	}
	key := selector + " " + a.Canonical()
	r.init()
	now := r.Now()
	r.mu.Lock()
	c, ok := r.inboxes[key]
	r.mu.Unlock()
	if ok && now.Before(c.expires) && (!force || now.Sub(c.fetched) < r.MinRefetch) {
		return c.value, nil
	}
	s, err := r.Sender(ctx, a.Domain, selector, false)
	if err != nil {
		return nil, err
	}
	var info *amx.InboxInfo
	ttl, err := r.get(ctx, APIURL(s.Doc.API, "inboxes", address), a.Domain, func(b []byte) error {
		i, err := amx.ParseInboxInfo(b)
		if err != nil {
			return err
		}
		if !amx.SameAddress(i.Address, address) {
			return fmt.Errorf("answer is about %s", i.Address)
		}
		info = i
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.inboxes[key] = cached[*amx.InboxInfo]{value: info, expires: now.Add(min(ttl, r.InboxTTL)), fetched: now}
	r.mu.Unlock()
	return info, nil
}

// APIURL joins the api base URL of a discovery document with a path
// segment and an optional value, which is path-escaped:
// APIURL("https://hub.example/amx", "inboxes", "bot@@x.dev") is
// https://hub.example/amx/inboxes/bot%40%40x.dev.
func APIURL(api, segment, value string) string {
	u := strings.TrimSuffix(api, "/") + "/" + segment
	if value != "" {
		u += "/" + PathSegment(value)
	}
	return u
}

// PathSegment percent-encodes every byte but the unreserved characters of
// RFC 3986, so that @, +, / and the other characters of an address are
// encoded as the specification shows (bot%40%40other.dev).
func PathSegment(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// get fetches a JSON document, checks it with parse and returns how long
// it may be cached.
func (r *Resolver) get(ctx context.Context, u, domain string, parse func([]byte) error) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, &Error{Domain: domain, Err: err}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		// A host name that does not exist is final; other failures may pass.
		var dnsErr *net.DNSError
		notFound := errors.As(err, &dnsErr) && dnsErr.IsNotFound
		return 0, &Error{Domain: domain, Temporary: !notFound, Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes+1))
	if err != nil {
		return 0, &Error{Domain: domain, Temporary: true, Err: err}
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound:
		if b, err := amx.ParseErrorBody(body); err == nil {
			if e := b.Error.AsError(); e.Reason == amx.ReasonUnknownRecipient {
				return 0, e
			}
		}
		return 0, &Error{Domain: domain, Err: fmt.Errorf("GET %s: %s", u, resp.Status)}
	default:
		temp := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return 0, &Error{Domain: domain, Temporary: temp, Err: fmt.Errorf("GET %s: %s", u, resp.Status)}
	}
	if len(body) > maxDocBytes {
		return 0, &Error{Domain: domain, Err: fmt.Errorf("GET %s: document too large", u)}
	}
	if err := parse(body); err != nil {
		return 0, &Error{Domain: domain, Err: fmt.Errorf("GET %s: %w", u, err)}
	}
	return Freshness(resp.Header, r.Now(), r.DefaultTTL), nil
}

// Freshness returns how long a response may be kept, from its
// Cache-Control and Expires headers (RFC 9111), or def when it has
// neither. no-store and no-cache give 0.
func Freshness(h http.Header, now time.Time, def time.Duration) time.Duration {
	for _, d := range strings.Split(strings.Join(h.Values("Cache-Control"), ","), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(d), "=")
		switch strings.ToLower(k) {
		case "no-store", "no-cache":
			return 0
		case "s-maxage", "max-age":
			if n, err := strconv.Atoi(strings.Trim(v, `"`)); err == nil {
				ttl := time.Duration(n) * time.Second
				if age, err := strconv.Atoi(h.Get("Age")); err == nil {
					ttl -= time.Duration(age) * time.Second
				}
				return max(ttl, 0)
			}
		}
	}
	if e := h.Get("Expires"); e != "" {
		t, err := http.ParseTime(e)
		if err != nil {
			return 0
		}
		base := now
		if d, err := http.ParseTime(h.Get("Date")); err == nil {
			base = d
		}
		return max(t.Sub(base), 0)
	}
	return def
}
