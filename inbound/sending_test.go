package inbound_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/internal/testnet"
)

// withMailer adds mailer.example, a sending server of hub.example: the
// record mailer._amx.hub.example names it. It sends for news@@hub.example
// and answers GET /inboxes for that address.
func (w *world) withMailer(t *testing.T) *host {
	w.net.SetTXT("mailer._amx.hub.example", "v=amx1; server=mailer.example")
	return w.newHost(t, "mailer.example", "", testKey(t, "k2026-12", "amx test mailer.example k2026-12"),
		testnet.NewProvider(nil, "news@@hub.example"))
}

func TestSendingServer(t *testing.T) {
	w := newWorld(t)
	mailer := w.withMailer(t)
	ctx := context.Background()

	send := func(m *amx.Message, selector string, k amx.SigningKey) (string, *amx.Error) {
		t.Helper()
		if err := m.SignAsSendingServer(selector, k); err != nil {
			t.Fatal(err)
		}
		d := one(t, mailer.sender.Deliver(ctx, m))
		if d.Err != nil {
			return "", d.Err
		}
		return reasons(d)[0], nil
	}

	// Signed by the sending server the record names: accepted.
	m := w.message(t, "news@@hub.example", "bot@@other.dev")
	if got, e := send(m, "mailer", mailer.key); e != nil || got != "bot@@other.dev=accepted" {
		t.Fatalf("sending server: %v %v", got, e)
	}

	// The status report goes back to the sending server, not to the server of hub.example.
	r := &amx.StatusReport{V: amx.Version, MessageID: m.MessageID, Recipient: "bot@@other.dev",
		Status: amx.StatusRead, At: w.clock.Now()}
	if err := r.Sign(w.other.key); err != nil {
		t.Fatal(err)
	}
	if e := w.other.sender.SendStatus(ctx, r, "hub.example", "mailer"); e != nil {
		t.Fatal(e)
	}
	if len(mailer.provider.Reports) != 1 || len(w.hub.provider.Reports) != 0 {
		t.Errorf("reports: mailer %d, hub %d", len(mailer.provider.Reports), len(w.hub.provider.Reports))
	}

	// The client signature is checked with the keys the sending server
	// publishes; the server of hub.example has no such mailbox.
	client := testKey(t, "c1", "amx test news client c1")
	mailer.provider.Mailboxes["news@@hub.example"].ClientKeys = []amx.ClientKey{{ID: "c1", Alg: amx.AlgMLDSA65, PublicKey: pub(t, client)}}
	m = w.message(t, "news@@hub.example", "bot@@other.dev")
	if err := m.Sign(amx.ByClient, client); err != nil {
		t.Fatal(err)
	}
	if got, e := send(m, "mailer", mailer.key); e != nil || got != "bot@@other.dev=accepted" {
		t.Fatalf("client signature: %v %v", got, e)
	}

	// The key of hub.example's own server under mailer's selector: rejected.
	if _, e := send(w.message(t, "news@@hub.example", "bot@@other.dev"), "mailer", w.hub.key); e == nil || e.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("wrong key for the selector: %v", e)
	}
	// The sending server without its selector: checked with hub.example's keys, rejected.
	if d := one(t, mailer.sender.Deliver(ctx, signed(t, w.message(t, "news@@hub.example", "bot@@other.dev"), mailer.key))); d.Err == nil || d.Err.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("no selector: %+v", d.Err)
	}
	// A selector without a record names no server.
	if _, e := send(w.message(t, "news@@hub.example", "bot@@other.dev"), "news", mailer.key); e == nil || e.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("selector without a record: %v", e)
	}

	// The domain owner removes the record: once the DNS cache expires,
	// messages of the sending server are rejected.
	w.net.SetTXT("mailer._amx.hub.example")
	w.clock.Add(6 * time.Minute)
	if _, e := send(w.message(t, "news@@hub.example", "bot@@other.dev"), "mailer", mailer.key); e == nil || e.Reason != amx.ReasonSignatureInvalid {
		t.Errorf("record removed: %v", e)
	}
}

// The files of a message signed by a sending server are on that server.
func TestSendingServerFiles(t *testing.T) {
	w := newWorld(t)
	mailer := w.withMailer(t)
	ctx := context.Background()
	content := []byte("%PDF-1.7 newsletter")
	sum := sha256.Sum256(content)
	mailer.provider.Files["f_news"] = content
	w.hub.provider.Files["f_news"] = content

	m := w.message(t, "news@@hub.example", "bot@@other.dev")
	m.FilesAvailableUntil = m.CreatedAt.Add(amx.MinFilesAvailable)
	m.Parts = append(m.Parts,
		amx.FilePart("https://mailer.example/amx/files/f_news", hex.EncodeToString(sum[:]), int64(len(content)), "application/pdf", "n.pdf"),
		amx.FilePart("https://mx.hub.example/amx/files/f_news", hex.EncodeToString(sum[:]), int64(len(content)), "application/pdf", "n.pdf"),
	)
	if err := m.SignAsSendingServer("mailer", mailer.key); err != nil {
		t.Fatal(err)
	}
	if d := one(t, mailer.sender.Deliver(ctx, m)); d.Err != nil {
		t.Fatal(d.Err)
	}
	got, _ := amx.ParseMessage(w.other.provider.Raw["news@@hub.example "+m.MessageID])
	var buf bytes.Buffer
	if e := w.other.sender.FetchFile(ctx, got, got.Parts[1], amx.MinFileBytes, &buf); e != nil || !bytes.Equal(buf.Bytes(), content) {
		t.Errorf("file on the sending server: %v", e)
	}
	// The server of hub.example did not sign this message.
	if e := w.other.sender.FetchFile(ctx, got, got.Parts[2], amx.MinFileBytes, &bytes.Buffer{}); e == nil || e.Reason != amx.ReasonFileNotAvailable {
		t.Errorf("file on another server: %v", e)
	}
}

// A recipient server that understands only 0.1 cannot take a message of a
// sending server: the sender does not even send it.
func TestSendingServerOldRecipient(t *testing.T) {
	w := newWorld(t)
	mailer := w.withMailer(t)
	w.other.doc.AMX = []string{"0.1"}
	m := w.message(t, "news@@hub.example", "bot@@other.dev")
	if err := m.SignAsSendingServer("mailer", mailer.key); err != nil {
		t.Fatal(err)
	}
	if d := one(t, mailer.sender.Deliver(context.Background(), m)); d.Err == nil || d.Err.Reason != amx.ReasonVersionNotSupported {
		t.Errorf("old recipient: %+v", d.Err)
	}
	if w.net.Count("POST https://other.dev/amx/messages") != 0 {
		t.Error("the message was sent")
	}
}

func TestSelectorChecks(t *testing.T) {
	k := testKey(t, "k2026-12", "amx test mailer.example k2026-12")
	m := &amx.Message{V: "0.1", MessageID: amx.NewMessageID(), From: "news@@hub.example", To: []string{"bot@@other.dev"},
		CreatedAt: time.Now(), Parts: []amx.Part{amx.TextPart("Hello")}}
	if err := m.SignAsSendingServer("mailer", k); err == nil {
		t.Error("a 0.1 message signed by a sending server")
	}
	m.V = amx.Version
	for _, bad := range []string{"", "Mailer", "a.b", "-x", "x-", "mail_er"} {
		if err := m.SignAsSendingServer(bad, k); err == nil {
			t.Errorf("selector %q accepted", bad)
		}
	}
	if err := m.SignAsSendingServer("mailer-2", k); err != nil {
		t.Fatal(err)
	}
	b, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got, err := amx.ParseMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerSelector() != "mailer-2" {
		t.Errorf("selector after parsing: %q", got.ServerSelector())
	}
}
