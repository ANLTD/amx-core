package amx_test

// Conformance tests against the examples of the specification:
// testdata/amx-protocol-v0.2/examples.json, examples/examples.json of
// github.com/ANLTD/amx-protocol at tag v0.2.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/jcs"
)

const examplesPath = "testdata/amx-protocol-v0.2/examples.json"

type examples struct {
	Envelopes map[string]json.RawMessage `json:"envelopes"`
	Other     map[string]json.RawMessage `json:"other"`
	Negative  map[string]json.RawMessage `json:"negative"`
	Vector    struct {
		Envelope              json.RawMessage `json:"envelope"`
		JCSSigningInput       string          `json:"jcsSigningInput"`
		JCSSigningInputSHA256 string          `json:"jcsSigningInputSha256"`
		Context               string          `json:"context"`
		PublicKey             string          `json:"publicKey"`
		TestSeedLabel         string          `json:"testSeedLabel"`
	} `json:"vector"`
}

func loadExamples(t *testing.T) *examples {
	t.Helper()
	b, err := os.ReadFile(examplesPath)
	if err != nil {
		t.Fatal(err)
	}
	var ex examples
	if err := json.Unmarshal(b, &ex); err != nil {
		t.Fatal(err)
	}
	if len(ex.Envelopes) != 12 || len(ex.Other) != 8 || len(ex.Negative) != 25 {
		t.Fatalf("examples: got %d envelopes, %d other, %d negative", len(ex.Envelopes), len(ex.Other), len(ex.Negative))
	}
	return &ex
}

// Test keys of the specification: seed = SHA-256 of a public label.
// TEST ONLY.
func testKey(t *testing.T, id, label string) amx.SigningKey {
	t.Helper()
	seed := sha256.Sum256([]byte(label))
	k, err := amx.NewSigningKey(id, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	k.Deterministic = true
	return k
}

type testKeys struct {
	hub, hubPrev, other, client amx.SigningKey
	// mailer is the sending server of hub.example: the record
	// mailer._amx.hub.example names mailer.example.
	mailer amx.SigningKey
}

func keys(t *testing.T) testKeys {
	return testKeys{
		hub:     testKey(t, "k2026-12", "amx test hub.example k2026-12"),
		hubPrev: testKey(t, "k2026-06", "amx test hub.example k2026-06"),
		other:   testKey(t, "k2026-12", "amx test other.dev k2026-12"),
		client:  testKey(t, "c1", "amx test planner client c1"),
		mailer:  testKey(t, "k2026-12", "amx test mailer.example k2026-12"),
	}
}

func public(t *testing.T, ks ...amx.SigningKey) []amx.PublicKey {
	t.Helper()
	var out []amx.PublicKey
	for _, k := range ks {
		b, err := k.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		pk, err := amx.NewPublicKey(k.ID, b)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pk)
	}
	return out
}

// serverKey is the signing key of the server that signed m: the sending
// server its selector names, or the server of the sender's domain.
func (k testKeys) serverKey(m *amx.Message) amx.SigningKey {
	if m.ServerSelector() == "mailer" {
		return k.mailer
	}
	if amx.DomainOf(m.From) == "hub.example" {
		return k.hub
	}
	return k.other
}

func TestTestKeysMatchPublishedKeys(t *testing.T) {
	ex, k := loadExamples(t), keys(t)
	pub := func(k amx.SigningKey) string {
		b, err := k.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	if ex.Vector.TestSeedLabel != "amx test hub.example k2026-12" || ex.Vector.PublicKey != pub(k.hub) {
		t.Error("vector public key differs from the key derived from its label")
	}
	d, err := amx.ParseDiscovery(ex.Other["discovery (amx.json)"])
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(d.Keys[0].PublicKey); got != pub(k.hub) {
		t.Error("discovery current key differs")
	}
	if got := base64.StdEncoding.EncodeToString(d.Keys[1].PublicKey); got != pub(k.hubPrev) {
		t.Error("discovery previous key differs")
	}
	in, err := amx.ParseInboxInfo(ex.Other["inbox info (GET /inboxes/planner%40%40hub.example)"])
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(in.ClientKeys[0].PublicKey); got != pub(k.client) {
		t.Error("client key c1 differs")
	}
}

func TestVector(t *testing.T) {
	ex := loadExamples(t)
	input, err := amx.SigningInput(ex.Vector.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if string(input) != ex.Vector.JCSSigningInput {
		t.Errorf("signing input:\n got %s\nwant %s", input, ex.Vector.JCSSigningInput)
	}
	sum := sha256.Sum256(input)
	if hex.EncodeToString(sum[:]) != ex.Vector.JCSSigningInputSHA256 {
		t.Error("SHA-256 of the signing input differs")
	}
	if ex.Vector.Context != amx.ContextEnvelope {
		t.Errorf("context %q", ex.Vector.Context)
	}
}

func TestEnvelopes(t *testing.T) {
	ex, k := loadExamples(t), keys(t)
	for name, raw := range ex.Envelopes {
		t.Run(name, func(t *testing.T) {
			m, err := amx.ParseMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			server := k.serverKey(m)
			if err := m.VerifyServer(public(t, server)); err != nil {
				t.Errorf("server signature: %v", err)
			}
			if err := m.VerifyClient(public(t, k.client)); err != nil {
				t.Errorf("client signature: %v", err)
			}

			// The struct gives the same signing input as the bytes it was read from.
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := amx.SigningInput(raw)
			got, err := amx.SigningInput(b)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("marshaled message has a different signing input:\n got %s\nwant %s", got, want)
			}

			// Signing again with the test keys gives the exact signatures.
			again, err := amx.ParseMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			again.Sig = nil
			for _, s := range m.Sig {
				var err error
				switch {
				case s.By == amx.ByClient:
					err = again.Sign(s.By, k.client)
				case s.Selector != "":
					err = again.SignAsSendingServer(s.Selector, server)
				default:
					err = again.Sign(s.By, server)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			for i := range m.Sig {
				if !bytes.Equal(again.Sig[i].Value, m.Sig[i].Value) || again.Sig[i].KeyID != m.Sig[i].KeyID || again.Sig[i].Selector != m.Sig[i].Selector {
					t.Errorf("signature %d (%s) differs from the example", i, m.Sig[i].By)
				}
			}
		})
	}
}

func TestSignatureProperties(t *testing.T) {
	ex, k := loadExamples(t), keys(t)
	raw := ex.Envelopes["answer to the question"]
	hub := public(t, k.hub)

	// Changed text: the signature fails.
	tampered := bytes.Replace(raw, []byte(`"All regions."`), []byte(`"All regions!"`), 1)
	m, err := amx.ParseMessage(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyServer(hub); amx.ReasonOf(err) != amx.ReasonSignatureInvalid {
		t.Errorf("tampered text: got %v, want SIGNATURE_INVALID", err)
	}

	// Same document, keys in another order and other whitespace: still verifies (JCS).
	var o map[string]json.RawMessage
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	names := []string{"sig", "parts", "inReplyTo", "createdAt", "to", "from", "messageId", "v"}
	var b strings.Builder
	b.WriteString("{\n")
	for i, n := range names {
		if i > 0 {
			b.WriteString(",\n")
		}
		b.WriteString("  \"" + n + "\" : " + string(o[n]))
	}
	b.WriteString("\n}")
	if len(o) != len(names) {
		t.Fatalf("example has %d fields", len(o))
	}
	m, err = amx.ParseMessage([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyServer(hub); err != nil {
		t.Errorf("reordered keys: %v", err)
	}

	// Randomized signing: another signature value, it still verifies.
	m, _ = amx.ParseMessage(raw)
	first := m.Sig[0].Value
	m.Sig = nil
	randomized := k.hub
	randomized.Deterministic = false
	if err := m.Sign(amx.ByServer, randomized); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(m.Sig[0].Value, first) {
		t.Error("randomized signature equals the deterministic one")
	}
	if err := m.VerifyServer(hub); err != nil {
		t.Errorf("randomized signature: %v", err)
	}

	// A signature from a key the server does not list: unknown key, so a
	// server fetches the discovery document again before it rejects.
	m, _ = amx.ParseMessage(raw)
	err = m.VerifyServer(public(t, k.hubPrev))
	if !isUnknownKey(err) {
		t.Errorf("unknown key: got %v", err)
	}
	// The previous key still listed next to the current one: verifies.
	if err := m.VerifyServer(public(t, k.hubPrev, k.hub)); err != nil {
		t.Errorf("current and previous keys: %v", err)
	}
	// The other server's key under the same keyId: fails.
	if err := m.VerifyServer(public(t, k.other)); amx.ReasonOf(err) != amx.ReasonSignatureInvalid || isUnknownKey(err) {
		t.Errorf("wrong key with the same id: got %v", err)
	}
}

func isUnknownKey(err error) bool {
	for e := err; e != nil; {
		if e == amx.ErrUnknownKey {
			return true
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

func TestOtherDocuments(t *testing.T) {
	ex, k := loadExamples(t), keys(t)

	for _, name := range []string{"discovery (amx.json)"} {
		if _, err := amx.ParseDiscovery(ex.Other[name]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{
		"inbox info (GET /inboxes/planner%40%40hub.example)",
		"inbox info with tools (GET /inboxes/bot%40%40other.dev)",
	} {
		if _, err := amx.ParseInboxInfo(ex.Other[name]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	results, err := amx.ParseDeliveryResults(ex.Other["POST /messages -> 200 (per recipient)"])
	if err != nil {
		t.Fatal(err)
	}
	// The same answer built with this package.
	built := amx.DeliveryResults{Results: []amx.Result{
		amx.Accepted("bot@@other.dev"),
		amx.Rejected("old@@other.dev", amx.Errorf(amx.ReasonUnknownRecipient, "No such mailbox").With("recipient", "old@@other.dev")),
	}}
	sameJSON(t, "POST /messages -> 200", built, ex.Other["POST /messages -> 200 (per recipient)"])
	if results.Results[1].Error.AsError().Reason != amx.ReasonUnknownRecipient {
		t.Error("rejected result: reason not read")
	}

	for name, reason := range map[string]amx.Reason{
		"POST /messages -> 401":                    amx.ReasonSignatureInvalid,
		"POST /messages -> 503 (Retry-After: 120)": amx.ReasonTemporaryFailure,
	} {
		body, err := amx.ParseErrorBody(ex.Other[name])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		e := body.Error.AsError()
		if e.Reason != reason || body.Error.Code != reason.HTTPStatus() || body.Error.Status != reason.RPCStatus() {
			t.Errorf("%s: got %+v", name, body.Error)
		}
		sameJSON(t, name, e.Body(), ex.Other[name])
	}
	if !amx.ReasonTemporaryFailure.Temporary() || amx.ReasonSignatureInvalid.Temporary() {
		t.Error("Temporary")
	}

	for _, name := range []string{"POST /status (content_stored)", "POST /status (content_expired)"} {
		raw := ex.Other[name]
		r, err := amx.ParseStatusReport(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := r.Verify(public(t, k.hub)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		first := r.Sig[0].Value
		r.Sig = nil
		if err := r.Sign(k.hub); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(r.Sig[0].Value, first) {
			t.Errorf("%s: signature differs from the example", name)
		}
	}
}

// sameJSON checks that v marshals to the same JSON as want.
func sameJSON(t *testing.T, name string, v any, want []byte) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	got, err := jcs.Transform(b)
	if err != nil {
		t.Fatal(err)
	}
	w, err := jcs.Transform(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, w) {
		t.Errorf("%s:\n got %s\nwant %s", name, got, w)
	}
}

// Every document the specification lists as broken is rejected.
func TestNegative(t *testing.T) {
	ex := loadExamples(t)
	for name, raw := range ex.Negative {
		_, err := amx.ParseMessage(raw)
		if amx.ReasonOf(err) != amx.ReasonSchemaInvalid {
			t.Errorf("%s: got %v, want SCHEMA_INVALID", name, err)
		}
	}
}

// The other broken documents of tests/check_examples.py.
func TestNegativeOther(t *testing.T) {
	ex := loadExamples(t)
	var expired map[string]any
	if err := json.Unmarshal(ex.Other["POST /status (content_expired)"], &expired); err != nil {
		t.Fatal(err)
	}
	delete(expired, "reason")
	noReason, _ := json.Marshal(expired)
	var stored map[string]any
	if err := json.Unmarshal(ex.Other["POST /status (content_stored)"], &stored); err != nil {
		t.Fatal(err)
	}
	stored["sig"].([]any)[0].(map[string]any)["selector"] = "mailer"
	withSelector, _ := json.Marshal(stored)

	tests := []struct {
		name  string
		parse func([]byte) error
		doc   string
	}{
		{"rejected result without error", parseResults, `{"results":[{"to":"a@@x.dev","status":"rejected"}]}`},
		{"tool without inputSchema", parseInbox, `{"address":"bot@@other.dev","clientKeys":[],"tools":[{"name":"x"}]}`},
		{"tool inputSchema root not object", parseInbox, `{"address":"bot@@other.dev","clientKeys":[],"tools":[{"name":"x","inputSchema":{"type":"string"}}]}`},
		{"old lowercase error body", parseError, `{"status":"rejected","code":"signature_invalid"}`},
		{"content_expired without reason", parseStatus, string(noReason)},
		{"status report signed with a selector", parseStatus, string(withSelector)},
	}
	for _, tt := range tests {
		if err := tt.parse([]byte(tt.doc)); amx.ReasonOf(err) != amx.ReasonSchemaInvalid {
			t.Errorf("%s: got %v, want SCHEMA_INVALID", tt.name, err)
		}
	}
}

func parseResults(b []byte) error { _, err := amx.ParseDeliveryResults(b); return err }
func parseInbox(b []byte) error   { _, err := amx.ParseInboxInfo(b); return err }
func parseError(b []byte) error   { _, err := amx.ParseErrorBody(b); return err }
func parseStatus(b []byte) error  { _, err := amx.ParseStatusReport(b); return err }
