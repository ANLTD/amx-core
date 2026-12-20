package amx_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
)

func TestParseAddress(t *testing.T) {
	good := []string{"planner@@hub.example", "trip.planner@@example.com", "bot+eu@@my-co.example.com",
		"a!#$%&'*+/=?^_`{|}~-z@@x.dev", strings.Repeat("a", 64) + "@@x.dev"}
	for _, s := range good {
		if _, err := amx.ParseAddress(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{"bot@other.dev", ".bot@@x.dev", "bot.@@x.dev", "b..ot@@x.dev", "bot@@x..dev", "bot@@localhost",
		strings.Repeat("a", 65) + "@@x.dev", "@@x.dev", "bot@@", "bot@@-x.dev", "bot@@x-.dev", "bö@@x.dev", "b ot@@x.dev",
		"bot@@x_y.dev", "bot@@" + strings.Repeat("a", 64) + ".dev", "a@@" + strings.Repeat("abcdefghi.", 25) + "dev"}
	for _, s := range bad {
		if _, err := amx.ParseAddress(s); err == nil {
			t.Errorf("%s: want error", s)
		}
	}
	a, _ := amx.ParseAddress("Planner@@Hub.Example")
	b, _ := amx.ParseAddress("planner@@hub.example")
	if !a.Equal(b) || a.Canonical() != "planner@@hub.example" || !amx.SameAddress(a.String(), b.String()) {
		t.Error("addresses differ only in case and must be equal")
	}
	if amx.DomainOf("Bot@@Other.Dev") != "other.dev" {
		t.Error("DomainOf")
	}
}

func newMessage(t *testing.T) *amx.Message {
	t.Helper()
	data, err := amx.DataPart(map[string]any{"month": "2026-12"}, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	return &amx.Message{
		V: amx.Version, MessageID: "0193c6f2-7a1b-7c3d-8e4f-5a6b7c8d9eff",
		From: "planner@@hub.example", To: []string{"bot@@other.dev"}, CreatedAt: created,
		Card:                &amx.Card{Name: "Planner <&>"},
		Tool:                "sales_report",
		Parts:               []amx.Part{amx.TextPart("Report please"), data, amx.FilePart("https://hub.example/amx/files/f_1", strings.Repeat("ab", 32), 0, "application/pdf", "r.pdf")},
		FilesAvailableUntil: created.Add(amx.MinFilesAvailable),
		Extra:               map[string]json.RawMessage{"futureField": json.RawMessage(`{"x":1}`)},
	}
}

func TestBuildSignVerify(t *testing.T) {
	k := keys(t)
	m := newMessage(t)
	if err := m.Sign(amx.ByClient, k.client); err != nil {
		t.Fatal(err)
	}
	if err := m.Sign(amx.ByServer, k.hub); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"Planner <&>"`)) || !bytes.Contains(b, []byte(`"createdAt":"2026-12-14T09:00:00.000Z"`)) {
		t.Errorf("unexpected JSON: %.300s", b)
	}
	got, err := amx.ParseMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.VerifyServer(public(t, k.hub)); err != nil {
		t.Error(err)
	}
	if err := got.VerifyClient(public(t, k.client)); err != nil {
		t.Error(err)
	}
	// A client signature with a key the mailbox does not list fails.
	if err := got.VerifyClient(public(t, k.hubPrev)); amx.ReasonOf(err) != amx.ReasonSignatureInvalid {
		t.Errorf("client key not listed: got %v", err)
	}
	if string(got.Extra["futureField"]) != `{"x":1}` {
		t.Error("unknown field not kept")
	}
	if p := got.Parts[2]; p.Kind != amx.PartURL || p.Info == nil || p.Info.Size == nil || *p.Info.Size != 0 {
		t.Errorf("file part not read back: %+v", p)
	}
	if !bytes.Equal(got.Raw(), b) {
		t.Error("Raw is not the bytes read")
	}

	// Removing the unknown field breaks the signature.
	var o map[string]json.RawMessage
	_ = json.Unmarshal(b, &o)
	delete(o, "futureField")
	b2, _ := json.Marshal(o)
	m2, err := amx.ParseMessage(b2)
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.VerifyServer(public(t, k.hub)); amx.ReasonOf(err) != amx.ReasonSignatureInvalid {
		t.Errorf("removed field: got %v", err)
	}
}

func TestStatusReportSignVerify(t *testing.T) {
	k := keys(t)
	r := &amx.StatusReport{V: amx.Version, MessageID: "0193c6f2-7a1b-7c3d-8e4f-5a6b7c8d9e05",
		Recipient: "planner@@hub.example", Status: amx.StatusContentExpired, Reason: amx.ReasonFileHashMismatch, At: time.Now()}
	if err := r.Sign(k.hub); err != nil {
		t.Fatal(err)
	}
	b, err := r.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got, err := amx.ParseStatusReport(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(public(t, k.hub)); err != nil {
		t.Error(err)
	}
	if err := got.Verify(public(t, k.other)); amx.ReasonOf(err) != amx.ReasonSignatureInvalid {
		t.Errorf("other server's key: got %v", err)
	}
}

func TestParseMessageErrors(t *testing.T) {
	ex := loadExamples(t)
	raw := string(ex.Envelopes["answer to the question"])
	tests := []struct {
		name string
		doc  string
		want amx.Reason
	}{
		{"unknown version", strings.Replace(raw, `"v": "0.2"`, `"v": "9.9"`, 1), amx.ReasonVersionNotSupported},
		{"not JSON", `{`, amx.ReasonSchemaInvalid},
		{"array", `[]`, amx.ReasonSchemaInvalid},
		{"duplicate key", strings.Replace(raw, `"v": "0.2",`, `"v": "0.2", "v": "0.2",`, 1), amx.ReasonSchemaInvalid},
		{"messageId not a UUID", strings.Replace(raw, `"0193c6f2-7a1b-7c3d-8e4f-5a6b7c8d9e04"`, `"m4"`, 1), amx.ReasonSchemaInvalid},
		{"empty to", regexp.MustCompile(`"to": \[\s*"bot@@other.dev"\s*\]`).ReplaceAllString(raw, `"to": []`), amx.ReasonSchemaInvalid},
		{"bad createdAt", strings.Replace(raw, `"2026-12-14T09:02:00.000Z"`, `"14 Dec 2026"`, 1), amx.ReasonSchemaInvalid},
	}
	for _, tt := range tests {
		if tt.doc == raw {
			t.Fatalf("%s: replacement did not apply", tt.name)
		}
		if _, err := amx.ParseMessage([]byte(tt.doc)); amx.ReasonOf(err) != tt.want {
			t.Errorf("%s: got %v, want %s", tt.name, err, tt.want)
		}
	}

	// filesAvailableUntil under 7 days after createdAt.
	m := newMessage(t)
	m.FilesAvailableUntil = m.CreatedAt.Add(amx.MinFilesAvailable - time.Second)
	if err := m.Sign(amx.ByServer, keys(t).hub); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); amx.ReasonOf(err) != amx.ReasonSchemaInvalid {
		t.Errorf("filesAvailableUntil too early: got %v", err)
	}
}

func TestCheckAge(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	m := &amx.Message{CreatedAt: now}
	cases := []struct {
		name    string
		created time.Time
		expires time.Time
		ok      bool
	}{
		{"now", now, time.Time{}, true},
		{"3 days 59 minutes old", now.Add(-amx.MaxMessageAge + time.Minute), time.Time{}, true},
		{"3 days 1 hour 1 minute old", now.Add(-amx.MaxMessageAge - time.Minute), time.Time{}, false},
		{"4 minutes ahead", now.Add(4 * time.Minute), time.Time{}, true},
		{"6 minutes ahead", now.Add(6 * time.Minute), time.Time{}, false},
		{"past expiresAt", now.Add(-time.Hour), now.Add(-time.Second), false},
		{"before expiresAt", now.Add(-time.Hour), now.Add(time.Second), true},
	}
	for _, c := range cases {
		m.CreatedAt, m.ExpiresAt = c.created, c.expires
		err := m.CheckAge(now)
		if c.ok && err != nil || !c.ok && amx.ReasonOf(err) != amx.ReasonExpired {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
}

func TestErrorStatus(t *testing.T) {
	cases := map[amx.Reason][2]any{
		amx.ReasonSchemaInvalid:       {400, "INVALID_ARGUMENT"},
		amx.ReasonTooLarge:            {400, "INVALID_ARGUMENT"},
		amx.ReasonExpired:             {400, "FAILED_PRECONDITION"},
		amx.ReasonVersionNotSupported: {400, "FAILED_PRECONDITION"},
		amx.ReasonSignatureInvalid:    {401, "UNAUTHENTICATED"},
		amx.ReasonPolicyRejected:      {403, "PERMISSION_DENIED"},
		amx.ReasonUnknownRecipient:    {404, "NOT_FOUND"},
		amx.ReasonFileNotAvailable:    {404, "NOT_FOUND"},
		amx.ReasonRateLimited:         {429, "RESOURCE_EXHAUSTED"},
		amx.ReasonTemporaryFailure:    {503, "UNAVAILABLE"},
	}
	for r, want := range cases {
		if r.HTTPStatus() != want[0] || r.RPCStatus() != want[1] {
			t.Errorf("%s: %d %s", r, r.HTTPStatus(), r.RPCStatus())
		}
		if r.Temporary() != (r == amx.ReasonRateLimited || r == amx.ReasonTemporaryFailure) {
			t.Errorf("%s: Temporary", r)
		}
	}
}

// selfSigned makes a TLS certificate for 127.0.0.1.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// handshake connects a client to a strict AMX server and returns the
// key exchange used or the error.
func handshake(t *testing.T, client *tls.Config) (tls.CurveID, error) {
	t.Helper()
	cert, pool := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", amx.TLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.(*tls.Conn).Handshake()
		c.Close()
	}()
	client = client.Clone()
	client.RootCAs = pool
	c, err := tls.Dial("tcp", ln.Addr().String(), client)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return c.ConnectionState().CurveID, nil
}

func TestTLS(t *testing.T) {
	id, err := handshake(t, amx.TLSConfig(nil))
	if err != nil || id != tls.X25519MLKEM768 {
		t.Errorf("strict client: %v, %v", id, err)
	}
	if _, err := handshake(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}); err == nil {
		t.Error("client without X25519MLKEM768 connected")
	}
	if _, err := handshake(t, &tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 client connected")
	}
	// A default Go client offers X25519MLKEM768 and connects.
	if id, err := handshake(t, &tls.Config{}); err != nil || id != tls.X25519MLKEM768 {
		t.Errorf("default client: %v, %v", id, err)
	}
	c := amx.TLSConfig(nil)
	if c.MinVersion != tls.VersionTLS13 || len(c.CurvePreferences) != 1 {
		t.Error("TLSConfig")
	}
}
