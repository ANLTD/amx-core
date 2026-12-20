package amx

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/ANLTD/amx-core/internal/jsonio"
)

// The same bytes signed under amx/envelope do not pass as a status report,
// and the other way round.
func TestContextSeparation(t *testing.T) {
	seed := sha256.Sum256([]byte("amx test hub.example k2026-12"))
	k, err := NewSigningKey("k2026-12", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := k.PublicKey()
	pk, _ := NewPublicKey(k.ID, pub)

	r := &StatusReport{V: Version, MessageID: "0193c6f2-7a1b-7c3d-8e4f-5a6b7c8d9e05",
		Recipient: "planner@@hub.example", Status: StatusContentStored, At: time.Now()}
	doc, _ := jsonio.Marshal(r)
	for _, tt := range []struct {
		context string
		ok      bool
	}{{ContextStatus, true}, {ContextEnvelope, false}, {"", false}} {
		s, err := signDoc(doc, tt.context, ByServer, "", k)
		if err != nil {
			t.Fatal(err)
		}
		r.Sig = []Signature{s}
		err = r.Verify([]PublicKey{pk})
		if (err == nil) != tt.ok {
			t.Errorf("signed with context %q: verify as status report gave %v", tt.context, err)
		}
		err = verifyDoc(doc, r.Sig, ContextEnvelope, ByServer, []PublicKey{pk}, false)
		if (err == nil) != (tt.context == ContextEnvelope) {
			t.Errorf("signed with context %q: verify as envelope gave %v", tt.context, err)
		}
	}
}
