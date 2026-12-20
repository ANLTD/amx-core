package amx

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/ANLTD/amx-core/internal/jsonio"
)

// DeliveryStatus is the status in a status report (spec: Status reports).
type DeliveryStatus string

// Delivery statuses.
const (
	StatusContentStored  DeliveryStatus = "content_stored"
	StatusContentExpired DeliveryStatus = "content_expired"
	StatusReceived       DeliveryStatus = "received"
	StatusRead           DeliveryStatus = "read"
)

var deliveryStatuses = []string{
	string(StatusContentStored), string(StatusContentExpired), string(StatusReceived), string(StatusRead),
}

// StatusReport is what the recipient server reports to the sender server
// about a message after it was accepted: POST /status (spec: Status reports).
type StatusReport struct {
	V         string
	MessageID string
	Recipient string
	Status    DeliveryStatus
	At        time.Time
	// Reason is set with content_expired: FILE_NOT_AVAILABLE, TOO_LARGE
	// or FILE_HASH_MISMATCH.
	Reason Reason
	Sig    []Signature
	// Extra holds fields this version does not define.
	Extra map[string]json.RawMessage

	raw []byte
}

type wireStatus struct {
	V         string         `json:"v"`
	MessageID string         `json:"messageId"`
	Recipient string         `json:"recipient"`
	Status    DeliveryStatus `json:"status"`
	At        string         `json:"at"`
	Reason    Reason         `json:"reason,omitempty"`
	Sig       []Signature    `json:"sig,omitempty"`
}

var statusFields = jsonFields[wireStatus]()

// MarshalJSON writes the report, with Extra fields.
func (r *StatusReport) MarshalJSON() ([]byte, error) {
	w := wireStatus{V: r.V, MessageID: r.MessageID, Recipient: r.Recipient, Status: r.Status,
		At: FormatTime(r.At), Reason: r.Reason, Sig: r.Sig}
	return marshalWithExtra(w, r.Extra, statusFields)
}

// Raw returns the bytes the report was read from, or nil.
func (r *StatusReport) Raw() []byte { return r.raw }

// Bytes returns Raw if the report was read, the marshaled struct otherwise.
func (r *StatusReport) Bytes() ([]byte, error) {
	if r.raw != nil {
		return r.raw, nil
	}
	return jsonio.Marshal(r)
}

// ParseStatusReport reads a status report and checks its version and
// format. Errors are *Error.
func ParseStatusReport(data []byte) (*StatusReport, error) {
	if err := checkDoc(data, (*validator).statusReport); err != nil {
		return nil, err
	}
	var w wireStatus
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	r := &StatusReport{V: w.V, MessageID: w.MessageID, Recipient: w.Recipient, Status: w.Status,
		Reason: w.Reason, Sig: w.Sig, raw: bytes.Clone(data)}
	var err error
	if r.At, err = parseTime(w.At); err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	if r.Extra, err = extraFields(data, statusFields); err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	return r, nil
}

// Sign adds the recipient server's signature with context amx/status.
func (r *StatusReport) Sign(k SigningKey) error {
	doc, err := jsonio.Marshal(r)
	if err != nil {
		return err
	}
	s, err := signDoc(doc, ContextStatus, ByServer, "", k)
	if err != nil {
		return err
	}
	r.Sig = append(r.Sig, s)
	r.raw = nil
	return nil
}

// Verify checks the server signature with the keys of the server of the
// recipient's domain (spec: Verifying a status report).
func (r *StatusReport) Verify(keys []PublicKey) error {
	doc, err := r.Bytes()
	if err != nil {
		return err
	}
	return verifyDoc(doc, r.Sig, ContextStatus, ByServer, keys, false)
}
