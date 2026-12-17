// Package testnet runs AMX servers on loopback for tests: TLS with a test
// certificate for any host name, DNS TXT records from a map, and a
// client that dials the test servers by host name.
package testnet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
	"github.com/ANLTD/amx-core/inbound"
)

// Net is a small network of AMX hosts.
type Net struct {
	t     testing.TB
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	pool  *x509.CertPool

	mu    sync.Mutex
	addrs map[string]string   // host -> listener address
	txt   map[string][]string // DNS name -> TXT records
	// Lookups counts DNS lookups and HTTP requests per URL, for cache tests.
	Requests map[string]int
}

// New makes an empty network.
func New(t testing.TB) *Net {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AMX test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &Net{t: t, ca: ca, caKey: key, pool: pool, addrs: map[string]string{}, txt: map[string][]string{},
		Requests: map[string]int{}}
}

// SetTXT sets the TXT records of a DNS name.
func (n *Net) SetTXT(name string, records ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.txt[name] = records
}

// LookupTXT answers from the records set with SetTXT.
func (n *Net) LookupTXT(_ context.Context, name string) ([]string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.Requests["dns:"+name]++
	if r, ok := n.txt[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// Cert returns a certificate for host, signed by the test CA.
func (n *Net) Cert(host string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{host}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, n.ca, &key.PublicKey, n.caKey)
	if err != nil {
		n.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Serve runs h as https://host with strict AMX TLS.
func (n *Net) Serve(host string, h http.Handler) *httptest.Server {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.Requests[r.Method+" https://"+host+r.URL.Path]++
		n.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	s.TLS = amx.TLSConfig(&tls.Config{Certificates: []tls.Certificate{n.Cert(host)}})
	s.StartTLS()
	n.t.Cleanup(s.Close)
	n.mu.Lock()
	n.addrs[host] = s.Listener.Addr().String()
	n.mu.Unlock()
	return s
}

// Unreachable makes host resolve to an address where nothing listens.
func (n *Net) Unreachable(host string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	n.mu.Lock()
	n.addrs[host] = addr
	n.mu.Unlock()
}

// Client returns an AMX HTTP client that reaches the test hosts.
func (n *Net) Client() *http.Client {
	c := amx.NewHTTPClient(&tls.Config{RootCAs: n.pool})
	tr := c.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		n.mu.Lock()
		a, ok := n.addrs[host]
		n.mu.Unlock()
		if !ok {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
		}
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}
	return c
}

// Resolver returns a discovery resolver on this network.
func (n *Net) Resolver(now func() time.Time) *discovery.Resolver {
	return &discovery.Resolver{LookupTXT: n.LookupTXT, Client: n.Client(), Now: now}
}

// Count returns how many times a key of Requests was seen.
func (n *Net) Count(key string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Requests[key]
}

// Provider is an in-memory inbound.Provider.
type Provider struct {
	mu sync.Mutex
	// Domains this server serves.
	Domains []string
	// Mailboxes by lowercase address.
	Mailboxes map[string]*amx.InboxInfo
	// Deny lists senders refused by every mailbox.
	Deny []string
	// Stored messages by "from messageId", with their recipients.
	Stored map[string][]string
	// Raw messages by "from messageId".
	Raw map[string][]byte
	// Files by ID.
	Files map[string][]byte
	// Reports received.
	Reports []*amx.StatusReport
	// Fail makes Store fail with this error.
	Fail error
}

// NewProvider returns a provider serving domains, with the given mailboxes.
func NewProvider(domains []string, mailboxes ...string) *Provider {
	p := &Provider{Domains: domains, Mailboxes: map[string]*amx.InboxInfo{}, Stored: map[string][]string{},
		Raw: map[string][]byte{}, Files: map[string][]byte{}}
	for _, m := range mailboxes {
		p.Mailboxes[strings.ToLower(m)] = &amx.InboxInfo{Address: m}
	}
	return p
}

func key(from, id string) string { return strings.ToLower(from) + " " + id }

// Check implements inbound.Provider.
func (p *Provider) Check(_ context.Context, m *amx.Message) (*inbound.Check, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := &inbound.Check{}
	_, c.Duplicate = p.Stored[key(m.From, m.MessageID)]
	for _, to := range m.To {
		served := false
		for _, d := range p.Domains {
			served = served || amx.DomainOf(to) == d
		}
		if !served {
			continue
		}
		rc := inbound.RecipientCheck{To: to}
		switch {
		case p.Mailboxes[strings.ToLower(to)] == nil:
			rc.Error = amx.Errorf(amx.ReasonUnknownRecipient, "No such mailbox")
		case contains(p.Deny, m.From):
			rc.Error = amx.Errorf(amx.ReasonPolicyRejected, "Sender not allowed")
		}
		c.Recipients = append(c.Recipients, rc)
	}
	return c, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if amx.SameAddress(x, s) {
			return true
		}
	}
	return false
}

// Store implements inbound.Provider.
func (p *Provider) Store(_ context.Context, m *amx.Message, recipients []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Fail != nil {
		return p.Fail
	}
	k := key(m.From, m.MessageID)
	if _, ok := p.Stored[k]; ok {
		return nil
	}
	p.Stored[k] = recipients
	p.Raw[k] = bytes.Clone(m.Raw())
	return nil
}

// Inbox implements inbound.Provider.
func (p *Provider) Inbox(_ context.Context, address string) (*amx.InboxInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i := p.Mailboxes[strings.ToLower(address)]; i != nil {
		return i, nil
	}
	return nil, amx.Errorf(amx.ReasonUnknownRecipient, "No such mailbox")
}

// File implements inbound.Provider.
func (p *Provider) File(_ context.Context, id string) (*inbound.File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.Files[id]
	if !ok {
		return nil, amx.Errorf(amx.ReasonFileNotAvailable, "No such file")
	}
	return &inbound.File{Body: io.NopCloser(bytes.NewReader(b)), Size: int64(len(b)), MediaType: "application/octet-stream"}, nil
}

// Status implements inbound.Provider.
func (p *Provider) Status(_ context.Context, r *amx.StatusReport) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Reports = append(p.Reports, r)
	return nil
}

// StoredCount returns how many messages are stored.
func (p *Provider) StoredCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.Stored)
}
