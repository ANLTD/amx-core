package amx

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/ANLTD/amx-core/internal/jsonio"
	"github.com/ANLTD/amx-core/jcs"
)

// Signature algorithm and context strings (spec: Signatures).
const (
	AlgMLDSA65      = "ML-DSA-65"
	ContextEnvelope = "amx/envelope"
	ContextStatus   = "amx/status"
)

// SignerRole says who made a signature.
type SignerRole string

// Signer roles.
const (
	ByServer SignerRole = "server"
	ByClient SignerRole = "client"
)

// Signature is one entry of sig.
type Signature struct {
	By SignerRole `json:"by"`
	// Selector is set only in the server signature of a sending server:
	// the selector of its DNS record <selector>._amx.<domain> (spec:
	// Sending servers). It is inside sig, so the signature does not cover it.
	Selector string `json:"selector,omitempty"`
	KeyID    string `json:"keyId"`
	Alg      string `json:"alg"`
	Value    []byte `json:"value"`
}

// SigningKey is a private key with its key ID. Signer is usually an
// *mldsa.PrivateKey with ML-DSA-65 parameters; a key in an HSM or KMS
// works too if it signs ML-DSA-65 with the context of *mldsa.Options.
type SigningKey struct {
	ID     string
	Signer crypto.Signer
	// Deterministic selects the deterministic variant of FIPS 204, which
	// the specification's examples use. It needs an *mldsa.PrivateKey.
	// By default signing is randomized (hedged).
	Deterministic bool
}

// NewSigningKey makes an ML-DSA-65 key from a 32-byte seed.
func NewSigningKey(id string, seed []byte) (SigningKey, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return SigningKey{}, err
	}
	return SigningKey{ID: id, Signer: sk}, nil
}

// GenerateSigningKey makes a new random ML-DSA-65 key. Keep its seed,
// Signer.(*mldsa.PrivateKey).Bytes(), secret.
func GenerateSigningKey(id string) (SigningKey, error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return SigningKey{}, err
	}
	return SigningKey{ID: id, Signer: sk}, nil
}

// PublicKey returns the encoded public key, to publish in keys of the
// discovery document or in clientKeys.
func (k SigningKey) PublicKey() ([]byte, error) {
	pk, ok := k.Signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("amx: key %s is not an ML-DSA key", k.ID)
	}
	if pk.Parameters() != mldsa.MLDSA65() {
		return nil, fmt.Errorf("amx: key %s is %s, not ML-DSA-65", k.ID, pk.Parameters())
	}
	return pk.Bytes(), nil
}

func (k SigningKey) sign(input []byte, context string) ([]byte, error) {
	opts := &mldsa.Options{Context: context}
	if k.Deterministic {
		sk, ok := k.Signer.(*mldsa.PrivateKey)
		if !ok {
			return nil, errors.New("amx: deterministic signing needs an *mldsa.PrivateKey")
		}
		return sk.SignDeterministic(input, opts)
	}
	return k.Signer.Sign(nil, input, opts)
}

// PublicKey is a public key with its key ID, for verifying.
type PublicKey struct {
	ID  string
	Key *mldsa.PublicKey
}

// NewPublicKey decodes an ML-DSA-65 public key.
func NewPublicKey(id string, encoded []byte) (PublicKey, error) {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), encoded)
	if err != nil {
		return PublicKey{}, fmt.Errorf("amx: key %s: %w", id, err)
	}
	return PublicKey{ID: id, Key: pk}, nil
}

// SigningInput returns the bytes a signature covers: the document without
// its sig field, in the canonical form of RFC 8785 (JCS).
func SigningInput(doc []byte) ([]byte, error) {
	o, err := parseObject(doc)
	if err != nil {
		return nil, err
	}
	delete(o, "sig")
	return jcs.Marshal(o)
}

// ErrUnknownKey is in the chain of the error returned when no signature
// names a key among the given keys. A server that gets it for keys from a
// cached discovery document fetches the document again once before it
// rejects the signature (spec: Caching).
var ErrUnknownKey = errors.New("amx: no signature with a known key")

// signDoc signs doc (marshaled, sig included) and returns the signature.
func signDoc(doc []byte, context string, by SignerRole, selector string, k SigningKey) (Signature, error) {
	input, err := SigningInput(doc)
	if err != nil {
		return Signature{}, err
	}
	value, err := k.sign(input, context)
	if err != nil {
		return Signature{}, err
	}
	return Signature{By: by, Selector: selector, KeyID: k.ID, Alg: AlgMLDSA65, Value: value}, nil
}

// verifyDoc checks the signatures by role in sigs against keys. At least
// one signature must name a key in keys, and every signature that names
// one must verify. With all set, every signature of the role must name a
// key in keys.
func verifyDoc(doc []byte, sigs []Signature, context string, by SignerRole, keys []PublicKey, all bool) error {
	input, err := SigningInput(doc)
	if err != nil {
		return err
	}
	found := false
	for _, s := range sigs {
		if s.By != by {
			continue
		}
		var key *PublicKey
		for i := range keys {
			if keys[i].ID == s.KeyID {
				key = &keys[i]
				break
			}
		}
		if key == nil {
			if all {
				return unknownKey(by, s.KeyID)
			}
			continue
		}
		found = true
		if s.Alg != AlgMLDSA65 || mldsa.Verify(key.Key, input, s.Value, &mldsa.Options{Context: context}) != nil {
			return Errorf(ReasonSignatureInvalid, "%s signature does not verify with key %s", by, s.KeyID).With("keyId", s.KeyID)
		}
	}
	if !found {
		return unknownKey(by, "")
	}
	return nil
}

func unknownKey(by SignerRole, keyID string) error {
	e := Errorf(ReasonSignatureInvalid, "no %s signature with a known key", by)
	if keyID != "" {
		e = Errorf(ReasonSignatureInvalid, "%s signature names unknown key %s", by, keyID).With("keyId", keyID)
	}
	e.cause = ErrUnknownKey
	return e
}

// Sign adds a signature to the message with context amx/envelope. A client
// signs before the server; both sign the same bytes.
func (m *Message) Sign(by SignerRole, k SigningKey) error {
	return m.sign(by, "", k)
}

// SignAsSendingServer adds the server signature of a sending server
// (spec: Sending servers): it names selector, the selector of the
// server's DNS record <selector>._amx.<domain of from>. The message needs
// version 0.2 or later.
func (m *Message) SignAsSendingServer(selector string, k SigningKey) error {
	if err := CheckSelector(selector); err != nil {
		return err
	}
	if m.V == "0.1" {
		return Errorf(ReasonSchemaInvalid, "a message signed by a sending server needs version 0.2 or later")
	}
	return m.sign(ByServer, selector, k)
}

func (m *Message) sign(by SignerRole, selector string, k SigningKey) error {
	doc, err := jsonio.Marshal(m)
	if err != nil {
		return err
	}
	s, err := signDoc(doc, ContextEnvelope, by, selector, k)
	if err != nil {
		return err
	}
	m.Sig = append(m.Sig, s)
	m.raw = nil
	return nil
}

// ServerSelector returns the selector named by the server signature, or
// "" when the message is signed by the server of the sender's domain. The
// keys to verify the server signature are those of the server found by
// discovery.Resolver.Sender for the domain of From and this selector.
func (m *Message) ServerSelector() string {
	for _, s := range m.Sig {
		if s.By == ByServer {
			return s.Selector
		}
	}
	return ""
}

// VerifyServer checks the server signature: a by: server signature whose
// keyId is among the keys of the signing server (the server of the
// sender's domain, or the sending server named by ServerSelector) must
// verify (spec: Verifying a message, step 3). Errors are SIGNATURE_INVALID;
// when no signature names a given key, the error wraps ErrUnknownKey.
func (m *Message) VerifyServer(keys []PublicKey) error {
	doc, err := m.Bytes()
	if err != nil {
		return err
	}
	return verifyDoc(doc, m.Sig, ContextEnvelope, ByServer, keys, false)
}

// HasClientSignature reports whether the message carries a client
// signature.
func (m *Message) HasClientSignature() bool {
	for _, s := range m.Sig {
		if s.By == ByClient {
			return true
		}
	}
	return false
}

// VerifyClient checks every client signature with the clientKeys of the
// sender's mailbox (spec: Verifying a message, step 4). A message without
// client signatures passes.
func (m *Message) VerifyClient(keys []PublicKey) error {
	if !m.HasClientSignature() {
		return nil
	}
	doc, err := m.Bytes()
	if err != nil {
		return err
	}
	return verifyDoc(doc, m.Sig, ContextEnvelope, ByClient, keys, true)
}
