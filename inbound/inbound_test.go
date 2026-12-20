package inbound_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
	"github.com/ANLTD/amx-core/inbound"
	"github.com/ANLTD/amx-core/internal/testnet"
	"github.com/ANLTD/amx-core/outbound"
)

// clock is a test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testKey(t *testing.T, id, label string) amx.SigningKey {
	t.Helper()
	seed := sha256.Sum256([]byte(label))
	k, err := amx.NewSigningKey(id, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(t *testing.T, k amx.SigningKey) []byte {
	t.Helper()
	b, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// host is one AMX server of the test network.
type host struct {
	name     string
	key      amx.SigningKey
	doc      *amx.Discovery
	provider *testnet.Provider
	server   *inbound.Server
	sender   *outbound.Sender
}

func (h *host) setKeys(t *testing.T, current amx.SigningKey, previous ...amx.SigningKey) {
	h.key = current
	h.doc.Keys = []amx.ServerKey{{ID: current.ID, Alg: amx.AlgMLDSA65, PublicKey: pub(t, current), Status: amx.KeyCurrent}}
	for _, p := range previous {
		h.doc.Keys = append(h.doc.Keys, amx.ServerKey{ID: p.ID, Alg: amx.AlgMLDSA65, PublicKey: pub(t, p), Status: amx.KeyPrevious})
	}
}

type world struct {
	net        *testnet.Net
	clock      *clock
	hub, other *host
}

func newWorld(t *testing.T) *world {
	w := &world{net: testnet.New(t), clock: &clock{t: time.Date(2026, 12, 14, 9, 0, 30, 0, time.UTC)}}
	// hub.example points to mx.hub.example; other.dev has no record and is its own server.
	w.net.SetTXT("_amx.hub.example", "v=spf1 -all", "v=amx1; server=mx.hub.example")
	w.hub = w.newHost(t, "mx.hub.example", "hub.example", testKey(t, "k2026-12", "amx test hub.example k2026-12"),
		testnet.NewProvider([]string{"hub.example"}, "planner@@hub.example"))
	w.other = w.newHost(t, "other.dev", "other.dev", testKey(t, "k2026-12", "amx test other.dev k2026-12"),
		testnet.NewProvider([]string{"other.dev"}, "bot@@other.dev", "Sales@@other.dev"))
	return w
}

func (w *world) newHost(t *testing.T, name, domain string, key amx.SigningKey, p *testnet.Provider) *host {
	h := &host{name: name, provider: p,
		doc: &amx.Discovery{AMX: amx.Versions, API: "https://" + name + "/amx",
			Limits: amx.Limits{MessageBytes: amx.MinMessageBytes, FileBytes: amx.MinFileBytes}}}
	h.setKeys(t, key)
	resolver := w.net.Resolver(w.clock.Now)
	h.server = &inbound.Server{Provider: p, Resolver: resolver, Discovery: h.doc, Now: w.clock.Now}
	h.sender = &outbound.Sender{Resolver: resolver}
	mux := http.NewServeMux()
	mux.Handle("/.well-known/amx.json", h.server.WellKnownHandler())
	mux.Handle("/amx/", http.StripPrefix("/amx", h.server.Handler()))
	w.net.Serve(name, mux)
	return h
}

var msgN = 0

func (w *world) message(t *testing.T, from string, to ...string) *amx.Message {
	msgN++
	return &amx.Message{V: amx.Version, MessageID: fmt.Sprintf("0193c6f2-7a1b-7c3d-8e4f-5a6b7c8d9%03x", msgN),
		From: from, To: to, CreatedAt: w.clock.Now(), Parts: []amx.Part{amx.TextPart("Please prepare the sales report.")}}
}

func signed(t *testing.T, m *amx.Message, k amx.SigningKey) *amx.Message {
	t.Helper()
	if err := m.Sign(amx.ByServer, k); err != nil {
		t.Fatal(err)
	}
	return m
}

func one(t *testing.T, ds []outbound.Delivery) outbound.Delivery {
	t.Helper()
	if len(ds) != 1 {
		t.Fatalf("got %d deliveries, want 1: %+v", len(ds), ds)
	}
	return ds[0]
}

func reasons(d outbound.Delivery) []string {
	var out []string
	for _, r := range d.Results {
		if r.Error != nil {
			out = append(out, r.To+"="+string(r.Error.AsError().Reason))
		} else {
			out = append(out, r.To+"="+r.Status)
		}
	}
	return out
}

func TestDeliver(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	m := signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev", "old@@other.dev", "SALES@@OTHER.DEV", "x@@hub.example"),
		w.hub.key)

	ds := w.hub.sender.Deliver(ctx, m)
	if len(ds) != 2 {
		t.Fatalf("got %d deliveries, want one per server: %+v", len(ds), ds)
	}
	d := ds[0]
	if d.Host != "other.dev" || d.Err != nil {
		t.Fatalf("other.dev: %+v", d)
	}
	got := strings.Join(reasons(d), " ")
	if got != "bot@@other.dev=accepted old@@other.dev=UNKNOWN_RECIPIENT SALES@@OTHER.DEV=accepted" {
		t.Errorf("results: %s", got)
	}
	if ds[1].Host != "mx.hub.example" || strings.Join(reasons(ds[1]), " ") != "x@@hub.example=UNKNOWN_RECIPIENT" {
		t.Errorf("hub.example: %+v", ds[1])
	}
	raw, _ := m.Bytes()
	if stored := w.other.provider.Raw["planner@@hub.example "+m.MessageID]; !bytes.Equal(stored, raw) {
		t.Error("stored bytes differ from the signed message")
	}

	fetches := w.net.Count("GET https://mx.hub.example/.well-known/amx.json")

	// A resend with another (randomized) signature: accepted, stored once.
	m.Sig = nil
	signed(t, m, w.hub.key)
	d = one(t, w.hub.sender.Deliver(ctx, m, "bot@@other.dev"))
	if d.Err != nil || reasons(d)[0] != "bot@@other.dev=accepted" || w.other.provider.StoredCount() != 1 {
		t.Errorf("resend: %+v, stored %d", d, w.other.provider.StoredCount())
	}

	// Discovery is cached: the resend fetched nothing again.
	if n := w.net.Count("GET https://mx.hub.example/.well-known/amx.json"); n != fetches {
		t.Errorf("hub amx.json fetched again: %d times", n)
	}
}

func TestPolicy(t *testing.T) {
	w := newWorld(t)
	w.other.provider.Deny = []string{"planner@@hub.example"}
	d := one(t, w.hub.sender.Deliver(context.Background(), signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev"), w.hub.key)))
	if strings.Join(reasons(d), "") != "bot@@other.dev=POLICY_REJECTED" || w.other.provider.StoredCount() != 0 {
		t.Errorf("%+v", d)
	}
}

func TestRejectWholeRequest(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	check := func(name string, m *amx.Message, want amx.Reason) {
		t.Helper()
		d := one(t, w.hub.sender.Deliver(ctx, m))
		if d.Err == nil || d.Err.Reason != want || d.Temporary() {
			t.Errorf("%s: got %+v, want %s", name, d.Err, want)
		}
	}

	tampered := signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev"), w.hub.key)
	tampered.Parts[0].Text += "!"
	check("changed text", tampered, amx.ReasonSignatureInvalid)

	check("signed with another server's key", signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev"), w.other.key),
		amx.ReasonSignatureInvalid)

	old := w.message(t, "planner@@hub.example", "bot@@other.dev")
	old.CreatedAt = w.clock.Now().Add(-amx.MaxMessageAge - time.Minute)
	check("too old", signed(t, old, w.hub.key), amx.ReasonExpired)

	future := w.message(t, "planner@@hub.example", "bot@@other.dev")
	future.CreatedAt = w.clock.Now().Add(10 * time.Minute)
	check("from the future", signed(t, future, w.hub.key), amx.ReasonExpired)

	gone := w.message(t, "planner@@hub.example", "bot@@other.dev")
	gone.ExpiresAt = w.clock.Now().Add(-time.Second)
	check("past expiresAt", signed(t, gone, w.hub.key), amx.ReasonExpired)

	// Requests the sender package refuses to make, sent by hand.
	post := func(name string, body []byte, want amx.Reason) {
		t.Helper()
		resp, err := w.net.Client().Post("https://other.dev/amx/messages", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		e, err := amx.ParseErrorBody(b)
		if err != nil || e.Error.AsError().Reason != want || resp.StatusCode != want.HTTPStatus() {
			t.Errorf("%s: %d %s", name, resp.StatusCode, b)
		}
	}
	v2 := signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev"), w.hub.key)
	raw, _ := v2.Bytes()
	post("unknown version", bytes.Replace(raw, []byte(`"v":"0.2"`), []byte(`"v":"9.9"`), 1), amx.ReasonVersionNotSupported)
	post("broken JSON", []byte(`{"v":"0.1",`), amx.ReasonSchemaInvalid)
	post("too large", bytes.Repeat([]byte(" "), amx.MinMessageBytes+1), amx.ReasonTooLarge)
	post("unknown sender domain", bytes.Replace(raw, []byte("planner@@hub.example"), []byte("planner@@nowhere.example"), 1), amx.ReasonSignatureInvalid)
}

func TestTemporaryFailure(t *testing.T) {
	w := newWorld(t)
	w.other.provider.Fail = errors.New("database is down")
	d := one(t, w.hub.sender.Deliver(context.Background(), signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev"), w.hub.key)))
	if !d.Temporary() || d.Err.Reason != amx.ReasonTemporaryFailure || d.Err.RetryAfter != time.Minute {
		t.Fatalf("%+v", d.Err)
	}
	if strings.Contains(d.Err.Message, "database") {
		t.Error("internal error text leaked to the other server")
	}
	// A server that cannot be reached is temporary too.
	w.net.Unreachable("down.example")
	d = one(t, w.hub.sender.Deliver(context.Background(), signed(t, w.message(t, "planner@@hub.example", "bot@@down.example"), w.hub.key)))
	if !d.Temporary() {
		t.Errorf("unreachable server: %+v", d.Err)
	}
	// A domain that does not exist is final.
	d = one(t, w.hub.sender.Deliver(context.Background(), signed(t, w.message(t, "planner@@hub.example", "bot@@nowhere.example"), w.hub.key)))
	if d.Err == nil || d.Temporary() || d.Err.Reason != amx.ReasonUnknownRecipient {
		t.Errorf("no such domain: %+v", d.Err)
	}
}

func TestKeyChange(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	send := func() outbound.Delivery {
		return one(t, w.hub.sender.Deliver(ctx, signed(t, w.message(t, "planner@@hub.example", "bot@@other.dev"), w.hub.key)))
	}
	if d := send(); d.Err != nil {
		t.Fatal(d.Err)
	}
	// hub.example changes keys; other.dev still has the old document cached.
	old := w.hub.key
	w.hub.setKeys(t, testKey(t, "k2027-01", "amx test hub.example k2027-01"), old)
	w.clock.Add(2 * time.Minute)
	if d := send(); d.Err != nil {
		t.Fatalf("after key change: %v", d.Err)
	}
	if n := w.net.Count("GET https://mx.hub.example/.well-known/amx.json"); n != 2 {
		t.Errorf("amx.json fetched %d times, want 2 (once again for the new key)", n)
	}
	// A key nobody publishes: rejected, and no new fetch within a minute
	// of the last one.
	w.hub.key = testKey(t, "k-unknown", "unknown")
	if d := send(); d.Err == nil || d.Err.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("unknown key: %+v", d.Err)
	}
	w.hub.key = testKey(t, "k-unknown2", "unknown2")
	send()
	if n := w.net.Count("GET https://mx.hub.example/.well-known/amx.json"); n != 2 {
		t.Errorf("amx.json fetched %d times, want 2: refetches are limited to one a minute", n)
	}
	// A minute later an unknown key may fetch once more.
	w.clock.Add(time.Minute)
	send()
	if n := w.net.Count("GET https://mx.hub.example/.well-known/amx.json"); n != 3 {
		t.Errorf("amx.json fetched %d times, want 3", n)
	}
}

func TestClientSignature(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	c1 := testKey(t, "c1", "amx test planner client c1")
	w.hub.provider.Mailboxes["planner@@hub.example"].ClientKeys = []amx.ClientKey{{ID: "c1", Alg: amx.AlgMLDSA65, PublicKey: pub(t, c1)}}

	m := w.message(t, "planner@@hub.example", "bot@@other.dev")
	if err := m.Sign(amx.ByClient, c1); err != nil {
		t.Fatal(err)
	}
	if d := one(t, w.hub.sender.Deliver(ctx, signed(t, m, w.hub.key))); d.Err != nil {
		t.Fatalf("client + server: %v", d.Err)
	}

	m = w.message(t, "planner@@hub.example", "bot@@other.dev")
	if err := m.Sign(amx.ByClient, testKey(t, "c1", "someone else")); err != nil {
		t.Fatal(err)
	}
	if d := one(t, w.hub.sender.Deliver(ctx, signed(t, m, w.hub.key))); d.Err == nil || d.Err.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("wrong client key: %+v", d.Err)
	}
}

func TestStatusReports(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	r := &amx.StatusReport{V: amx.Version, MessageID: "0193c6f2-7a1b-7c3d-8e4f-5a6b7c8d9e05",
		Recipient: "bot@@other.dev", Status: amx.StatusContentStored, At: w.clock.Now()}
	if err := r.Sign(w.other.key); err != nil {
		t.Fatal(err)
	}
	if e := w.other.sender.SendStatus(ctx, r, "hub.example", ""); e != nil {
		t.Fatal(e)
	}
	if len(w.hub.provider.Reports) != 1 || w.hub.provider.Reports[0].Status != amx.StatusContentStored {
		t.Fatalf("reports: %+v", w.hub.provider.Reports)
	}
	// A report about other.dev's recipient signed by hub.example's key: rejected.
	forged := &amx.StatusReport{V: amx.Version, MessageID: r.MessageID, Recipient: "bot@@other.dev",
		Status: amx.StatusRead, At: w.clock.Now()}
	if err := forged.Sign(w.hub.key); err != nil {
		t.Fatal(err)
	}
	if e := w.other.sender.SendStatus(ctx, forged, "hub.example", ""); e == nil || e.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("forged report: %v", e)
	}
}

func TestFiles(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	content := []byte("%PDF-1.7 sales report")
	sum := sha256.Sum256(content)
	w.hub.provider.Files["f_9Xk2mQ7vT1"] = content

	m := w.message(t, "planner@@hub.example", "bot@@other.dev")
	m.FilesAvailableUntil = m.CreatedAt.Add(amx.MinFilesAvailable)
	m.Parts = append(m.Parts,
		amx.FilePart("https://mx.hub.example/amx/files/f_9Xk2mQ7vT1", hex.EncodeToString(sum[:]), int64(len(content)), "application/pdf", "r.pdf"),
		amx.FilePart("https://mx.hub.example/amx/files/f_9Xk2mQ7vT1", strings.Repeat("0", 64), int64(len(content)), "", ""),
		amx.FilePart("https://mx.hub.example/amx/files/missing", hex.EncodeToString(sum[:]), int64(len(content)), "", ""),
		amx.FilePart("https://other.dev/amx/files/f_9Xk2mQ7vT1", hex.EncodeToString(sum[:]), int64(len(content)), "", ""),
		amx.FilePart("https://mx.hub.example/amx/files/f_9Xk2mQ7vT1", hex.EncodeToString(sum[:]), amx.MinFileBytes+1, "", ""),
	)
	if d := one(t, w.hub.sender.Deliver(ctx, signed(t, m, w.hub.key))); d.Err != nil {
		t.Fatal(d.Err)
	}
	got, _ := amx.ParseMessage(w.other.provider.Raw["planner@@hub.example "+m.MessageID])
	want := []amx.Reason{"", amx.ReasonFileHashMismatch, amx.ReasonFileNotAvailable, amx.ReasonFileNotAvailable, amx.ReasonTooLarge}
	for i, p := range got.Parts[1:] {
		var buf bytes.Buffer
		e := w.other.sender.FetchFile(ctx, got, p, amx.MinFileBytes, &buf)
		switch {
		case want[i] == "" && (e != nil || !bytes.Equal(buf.Bytes(), content)):
			t.Errorf("part %d: %v", i+1, e)
		case want[i] != "" && (e == nil || e.Reason != want[i]):
			t.Errorf("part %d: got %v, want %s", i+1, e, want[i])
		}
	}
}

func TestInbox(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.other.provider.Mailboxes["bot@@other.dev"].Tools = []amx.Tool{{Name: "sales_report", InputSchema: []byte(`{"type":"object"}`)}}
	info, err := w.hub.server.Resolver.Inbox(ctx, "Bot@@Other.dev", false)
	if err != nil || info.Address != "bot@@other.dev" || len(info.Tools) != 1 || info.ClientKeys == nil {
		t.Fatalf("%+v %v", info, err)
	}
	if n := w.net.Count("GET https://other.dev/amx/inboxes/Bot@@Other.dev"); n != 1 {
		t.Errorf("inbox fetched %d times", n)
	}
	// Characters of an address that need escaping in a path.
	w.other.provider.Mailboxes["a/b+c?d@@other.dev"] = &amx.InboxInfo{Address: "a/b+c?d@@other.dev"}
	if info, err := w.hub.server.Resolver.Inbox(ctx, "a/b+c?d@@other.dev", false); err != nil || info.Address != "a/b+c?d@@other.dev" {
		t.Errorf("escaped address: %+v %v", info, err)
	}
	_, err = w.hub.server.Resolver.Inbox(ctx, "nobody@@other.dev", false)
	if amx.ReasonOf(err) != amx.ReasonUnknownRecipient {
		t.Errorf("unknown mailbox: %v", err)
	}
	// The discovery document is served with caching headers.
	resp, err := w.net.Client().Get("https://other.dev/.well-known/amx.json")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if _, err := amx.ParseDiscovery(b); err != nil || discovery.Freshness(resp.Header, time.Now(), 0) != time.Hour {
		t.Errorf("amx.json: %v %v", err, resp.Header)
	}
}
