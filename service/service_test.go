package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/internal/testnet"
	"github.com/ANLTD/amx-core/service"
)

const token = "test-token-0123456789"

// fakeProvider is a provider's webhooks over an in-memory store.
type fakeProvider struct {
	*testnet.Provider
	storeDown atomic.Bool
	calls     atomic.Int32
	// selector is the selector the last store webhook named.
	selector atomic.Value
}

func (p *fakeProvider) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	amxErr := func(e *amx.Error) map[string]any {
		if e == nil {
			return nil
		}
		return map[string]any{"reason": e.Reason, "message": e.Message}
	}
	mux.HandleFunc("POST /check", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Message json.RawMessage }
		_ = json.NewDecoder(r.Body).Decode(&req)
		m, err := amx.ParseMessage(req.Message)
		if err != nil {
			t.Errorf("check webhook got a broken message: %v", err)
		}
		c, _ := p.Check(r.Context(), m)
		var rs []map[string]any
		for _, rc := range c.Recipients {
			rs = append(rs, map[string]any{"to": rc.To, "error": amxErr(rc.Error)})
		}
		reply(w, 200, map[string]any{"duplicate": c.Duplicate, "recipients": rs})
	})
	mux.HandleFunc("POST /store", func(w http.ResponseWriter, r *http.Request) {
		if p.storeDown.Load() {
			w.Header().Set("Retry-After", "90")
			http.Error(w, "db down", 503)
			return
		}
		var req struct {
			Message    json.RawMessage
			Recipients []string
			Selector   string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		p.selector.Store(req.Selector)
		m, err := amx.ParseMessage(req.Message)
		if err != nil {
			t.Errorf("store webhook got a broken message: %v", err)
		}
		_ = p.Store(r.Context(), m, req.Recipients)
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /inboxes/{address}", func(w http.ResponseWriter, r *http.Request) {
		info, err := p.Inbox(r.Context(), r.PathValue("address"))
		if err != nil {
			reply(w, 404, map[string]any{"error": map[string]any{"reason": "UNKNOWN_RECIPIENT"}})
			return
		}
		reply(w, 200, info)
	})
	mux.HandleFunc("GET /files/{id}", func(w http.ResponseWriter, r *http.Request) {
		f, err := p.File(r.Context(), r.PathValue("id"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(w, f.Body)
	})
	mux.HandleFunc("POST /status", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Report json.RawMessage }
		_ = json.NewDecoder(r.Body).Decode(&req)
		rep, err := amx.ParseStatusReport(req.Report)
		if err != nil {
			t.Errorf("status webhook got a broken report: %v", err)
		}
		_ = p.Status(r.Context(), rep)
		w.WriteHeader(204)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("webhook %s without the token", r.URL.Path)
			http.Error(w, "no", 401)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

type node struct {
	svc      *service.Service
	internal *httptest.Server
	provider *fakeProvider
}

func newNode(t *testing.T, n *testnet.Net, host, domain, label string, mailboxes ...string) *node {
	seed := sha256.Sum256([]byte(label))
	key, err := amx.NewSigningKey("k1", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{Provider: testnet.NewProvider([]string{domain}, mailboxes...)}
	webhooks := httptest.NewServer(p.handler(t))
	t.Cleanup(webhooks.Close)
	svc, err := service.New(service.Config{
		APIURL: "https://" + host + "/amx", Key: key, ProviderURL: webhooks.URL, Token: token,
		Resolver: n.Resolver(time.Now),
	})
	if err != nil {
		t.Fatal(err)
	}
	n.Serve(host, svc.PublicHandler())
	internal := httptest.NewServer(svc.InternalHandler())
	t.Cleanup(internal.Close)
	return &node{svc: svc, internal: internal, provider: p}
}

func (nd *node) call(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, nd.internal.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

type sendAnswer struct {
	Message    json.RawMessage
	Recipients []struct {
		To, Server, Status string
		Error              *struct{ Reason, Message string }
	}
	RetryAt *time.Time
	Attempt int
}

func TestService(t *testing.T) {
	n := testnet.New(t)
	n.SetTXT("_amx.hub.example", "v=amx1; server=mx.hub.example")
	hub := newNode(t, n, "mx.hub.example", "hub.example", "hub key", "planner@@hub.example")
	other := newNode(t, n, "other.dev", "other.dev", "other key", "bot@@other.dev")

	content := []byte("December report")
	sum := sha256.Sum256(content)
	hub.provider.Files["f1"] = content

	// The provider hands over an unsigned message; the service fills in
	// v, messageId and createdAt, signs and delivers.
	msg := map[string]any{
		"from": "planner@@hub.example", "to": []string{"bot@@other.dev", "old@@other.dev"},
		"filesAvailableUntil": amx.FormatTime(time.Now().Add(8 * 24 * time.Hour)),
		"parts": []any{
			map[string]any{"text": "Report attached."},
			map[string]any{"url": "https://mx.hub.example/amx/files/f1", "filename": "r.txt", "mediaType": "text/plain",
				"metadata": map[string]any{"amx": map[string]any{"sha256": hex.EncodeToString(sum[:]), "size": len(content)}}},
		},
	}
	code, body := hub.call(t, "POST", "/send", map[string]any{"message": msg})
	var ans sendAnswer
	if err := json.Unmarshal(body, &ans); code != 200 || err != nil {
		t.Fatalf("send: %d %s", code, body)
	}
	if len(ans.Recipients) != 2 || ans.Recipients[0].Status != "accepted" || ans.Recipients[1].Status != "rejected" ||
		ans.Recipients[1].Error.Reason != "UNKNOWN_RECIPIENT" || ans.RetryAt != nil {
		t.Fatalf("send answer: %s", body)
	}
	signed, err := amx.ParseMessage(ans.Message)
	if err != nil {
		t.Fatal(err)
	}
	stored := other.provider.Raw["planner@@hub.example "+signed.MessageID]
	if stored == nil {
		t.Fatal("other.dev did not store the message")
	}

	// A resend of the same signed message is accepted again and stored once.
	code, body = hub.call(t, "POST", "/send", map[string]any{"message": ans.Message, "recipients": []string{"bot@@other.dev"}, "attempt": 2})
	if code != 200 || !strings.Contains(string(body), `"status":"accepted"`) || other.provider.StoredCount() != 1 {
		t.Errorf("resend: %d %s", code, body)
	}

	// other.dev downloads the file through its service.
	code, body = other.call(t, "POST", "/files/fetch", map[string]any{"message": json.RawMessage(stored), "part": 1})
	if code != 200 || !bytes.Equal(body, content) {
		t.Errorf("fetch: %d %s", code, body)
	}
	code, body = other.call(t, "POST", "/files/fetch", map[string]any{"message": json.RawMessage(stored), "part": 0})
	if code != 400 {
		t.Errorf("fetch of a text part: %d %s", code, body)
	}

	// other.dev reports content_stored; hub.example's provider gets it.
	code, body = other.call(t, "POST", "/status", map[string]any{
		"report": map[string]any{"messageId": signed.MessageID, "recipient": "bot@@other.dev", "status": "content_stored"},
		"sender": "planner@@hub.example"})
	if code != 200 || !strings.Contains(string(body), `"status":"sent"`) {
		t.Fatalf("status: %d %s", code, body)
	}
	if len(hub.provider.Reports) != 1 || hub.provider.Reports[0].MessageID != signed.MessageID {
		t.Errorf("reports: %+v", hub.provider.Reports)
	}

	// Mailbox information of another server.
	code, body = hub.call(t, "GET", "/inboxes/bot%40%40other.dev", nil)
	if code != 200 || !strings.Contains(string(body), `"address":"bot@@other.dev"`) {
		t.Errorf("inbox: %d %s", code, body)
	}
	code, _ = hub.call(t, "GET", "/inboxes/nobody%40%40other.dev", nil)
	if code != 404 {
		t.Errorf("unknown inbox: %d", code)
	}

	// The provider of other.dev is down: pending, retry after its Retry-After.
	other.provider.storeDown.Store(true)
	code, body = hub.call(t, "POST", "/send", map[string]any{"message": map[string]any{
		"from": "planner@@hub.example", "to": []string{"bot@@other.dev"}, "parts": []any{map[string]any{"text": "Hi"}}}})
	ans = sendAnswer{}
	_ = json.Unmarshal(body, &ans)
	if code != 200 || ans.Recipients[0].Status != "pending" || ans.RetryAt == nil || time.Until(*ans.RetryAt) < 85*time.Second {
		t.Errorf("pending: %d %s", code, body)
	}

	// Broken requests.
	code, body = hub.call(t, "POST", "/send", map[string]any{"message": map[string]any{"from": "planner@@hub.example", "to": []string{"bot@other.dev"}, "parts": []any{map[string]any{"text": "x"}}}})
	if code != 400 || !strings.Contains(string(body), "SCHEMA_INVALID") {
		t.Errorf("bad address: %d %s", code, body)
	}
	req, _ := http.NewRequest("POST", hub.internal.URL+"/send", strings.NewReader("{}"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 401 {
		t.Errorf("no token: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
}

// A service that sends for hub.example as its sending server mailer: the
// recipient verifies it by mailer._amx.hub.example, the store webhook names
// the selector, and the status report goes back to the sending server.
func TestServiceSendingServer(t *testing.T) {
	n := testnet.New(t)
	n.SetTXT("_amx.hub.example", "v=amx1; server=mx.hub.example")
	n.SetTXT("mailer._amx.hub.example", "v=amx1; server=mailer.example")
	hub := newNode(t, n, "mx.hub.example", "hub.example", "hub key", "planner@@hub.example")
	mailer := newNode(t, n, "mailer.example", "mailer.example", "mailer key", "news@@hub.example")
	other := newNode(t, n, "other.dev", "other.dev", "other key", "bot@@other.dev")

	msg := map[string]any{"from": "news@@hub.example", "to": []string{"bot@@other.dev"},
		"parts": []any{map[string]any{"text": "Weekly digest."}}}
	code, body := mailer.call(t, "POST", "/send", map[string]any{"message": msg, "selector": "mailer"})
	var ans sendAnswer
	if err := json.Unmarshal(body, &ans); code != 200 || err != nil || len(ans.Recipients) != 1 || ans.Recipients[0].Status != "accepted" {
		t.Fatalf("send: %d %s", code, body)
	}
	signed, err := amx.ParseMessage(ans.Message)
	if err != nil {
		t.Fatal(err)
	}
	if signed.ServerSelector() != "mailer" || signed.V != amx.Version {
		t.Errorf("signed message: selector %q, v %s", signed.ServerSelector(), signed.V)
	}
	if got, _ := other.provider.selector.Load().(string); got != "mailer" {
		t.Errorf("store webhook selector: %q", got)
	}

	code, body = other.call(t, "POST", "/status", map[string]any{
		"report": map[string]any{"messageId": signed.MessageID, "recipient": "bot@@other.dev", "status": "read"},
		"sender": "news@@hub.example", "selector": "mailer"})
	if code != 200 || !strings.Contains(string(body), `"status":"sent"`) {
		t.Fatalf("status: %d %s", code, body)
	}
	if len(mailer.provider.Reports) != 1 || len(hub.provider.Reports) != 0 {
		t.Errorf("reports: mailer %d, hub %d", len(mailer.provider.Reports), len(hub.provider.Reports))
	}

	code, body = mailer.call(t, "POST", "/send", map[string]any{"message": msg, "selector": "Mailer.eu"})
	if code != 400 || !strings.Contains(string(body), "SCHEMA_INVALID") {
		t.Errorf("bad selector: %d %s", code, body)
	}
	code, body = other.call(t, "POST", "/status", map[string]any{
		"report": map[string]any{"messageId": signed.MessageID, "recipient": "bot@@other.dev", "status": "read"},
		"sender": "news@@hub.example", "selector": "-x"})
	if code != 400 {
		t.Errorf("status with a bad selector: %d %s", code, body)
	}
}

func TestNewChecksConfig(t *testing.T) {
	seed := make([]byte, 32)
	key, _ := amx.NewSigningKey("k1", seed)
	good := service.Config{APIURL: "https://mx.example.com/amx", Key: key, ProviderURL: "http://app/amx", Token: token}
	if _, err := service.New(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*service.Config){
		"http api":     func(c *service.Config) { c.APIURL = "http://mx.example.com/amx" },
		"no key":       func(c *service.Config) { c.Key = amx.SigningKey{} },
		"no provider":  func(c *service.Config) { c.ProviderURL = "" },
		"short token":  func(c *service.Config) { c.Token = "abc" },
		"small limits": func(c *service.Config) { c.Limits.MessageBytes = 1000 },
	} {
		c := good
		mod(&c)
		if _, err := service.New(c); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	_ = context.Background
}
