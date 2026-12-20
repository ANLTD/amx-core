package amx

import (
	"encoding/json"

	"github.com/ANLTD/amx-core/internal/jsonio"
)

// Minimum limits every server accepts (spec: Limits).
const (
	MinMessageBytes = 1 << 20  // 1 MB, the body of POST /messages
	MinFileBytes    = 25 << 20 // 25 MB, one file of a url part
)

// Server key statuses.
const (
	KeyCurrent  = "current"
	KeyPrevious = "previous"
)

// Discovery is the discovery document, /.well-known/amx.json
// (spec: Discovery document).
type Discovery struct {
	AMX        []string    `json:"amx"`
	API        string      `json:"api"`
	Keys       []ServerKey `json:"keys"`
	Limits     Limits      `json:"limits"`
	Extensions []string    `json:"extensions,omitempty"`
}

// ServerKey is a server signing key in the discovery document.
type ServerKey struct {
	ID        string `json:"id"`
	Alg       string `json:"alg"`
	PublicKey []byte `json:"publicKey"`
	Status    string `json:"status"`
}

// Limits are the actual size limits of a server.
type Limits struct {
	MessageBytes int64 `json:"messageBytes"`
	FileBytes    int64 `json:"fileBytes"`
}

// ParseDiscovery reads a discovery document and checks its format.
func ParseDiscovery(data []byte) (*Discovery, error) {
	var d Discovery
	if err := parseChecked(data, &d, (*validator).discovery); err != nil {
		return nil, err
	}
	return &d, nil
}

// PublicKeys returns the server keys for verifying signatures.
func (d *Discovery) PublicKeys() ([]PublicKey, error) {
	keys := make([]PublicKey, 0, len(d.Keys))
	for _, k := range d.Keys {
		pk, err := NewPublicKey(k.ID, k.PublicKey)
		if err != nil {
			return nil, err
		}
		keys = append(keys, pk)
	}
	return keys, nil
}

// InboxInfo is the public information about a mailbox, the answer of
// GET /inboxes/{address} (spec: Server API).
type InboxInfo struct {
	Address    string      `json:"address"`
	Card       *Card       `json:"card,omitempty"`
	ClientKeys []ClientKey `json:"clientKeys"`
	Tools      []Tool      `json:"tools,omitempty"`
}

// ClientKey is the public key of one client (agent) of a mailbox.
type ClientKey struct {
	ID        string `json:"id"`
	Alg       string `json:"alg"`
	PublicKey []byte `json:"publicKey"`
}

// Tool is a structured message a mailbox accepts, with the fields of an
// MCP Tool (spec: Structured messages).
type Tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
}

// MarshalJSON writes clientKeys as [] when there are none.
func (i InboxInfo) MarshalJSON() ([]byte, error) {
	type plain InboxInfo
	if i.ClientKeys == nil {
		i.ClientKeys = []ClientKey{}
	}
	return jsonio.Marshal(plain(i))
}

// ParseInboxInfo reads the answer of GET /inboxes/{address} and checks
// its format.
func ParseInboxInfo(data []byte) (*InboxInfo, error) {
	var i InboxInfo
	if err := parseChecked(data, &i, (*validator).inboxInfo); err != nil {
		return nil, err
	}
	return &i, nil
}

// PublicKeys returns the client keys for verifying client signatures.
func (i *InboxInfo) PublicKeys() ([]PublicKey, error) {
	keys := make([]PublicKey, 0, len(i.ClientKeys))
	for _, k := range i.ClientKeys {
		pk, err := NewPublicKey(k.ID, k.PublicKey)
		if err != nil {
			return nil, err
		}
		keys = append(keys, pk)
	}
	return keys, nil
}

// Results of one recipient in the answer of POST /messages.
const (
	ResultAccepted = "accepted"
	ResultRejected = "rejected"
)

// DeliveryResults is the 200 answer of POST /messages: one result per
// recipient the server serves.
type DeliveryResults struct {
	Results []Result `json:"results"`
}

// Result is the answer for one recipient.
type Result struct {
	To     string  `json:"to"`
	Status string  `json:"status"`
	Error  *Status `json:"error,omitempty"`
}

// Accepted returns the result for an accepted recipient.
func Accepted(to string) Result { return Result{To: to, Status: ResultAccepted} }

// Rejected returns the result for a rejected recipient.
func Rejected(to string, e *Error) Result {
	s := e.Status()
	return Result{To: to, Status: ResultRejected, Error: &s}
}

// MarshalJSON writes results as [] when there are none.
func (d DeliveryResults) MarshalJSON() ([]byte, error) {
	type plain DeliveryResults
	if d.Results == nil {
		d.Results = []Result{}
	}
	return jsonio.Marshal(plain(d))
}

// ParseDeliveryResults reads the 200 answer of POST /messages and checks
// its format.
func ParseDeliveryResults(data []byte) (*DeliveryResults, error) {
	var d DeliveryResults
	if err := parseChecked(data, &d, (*validator).deliveryResults); err != nil {
		return nil, err
	}
	return &d, nil
}

// checkDoc reads data as a JSON object and checks its format with check.
// Errors are *Error.
func checkDoc(data []byte, check func(*validator, object)) error {
	o, err := parseObject(data)
	if err != nil {
		return err
	}
	val := &validator{}
	check(val, o)
	return val.err()
}

// parseChecked checks data with check and decodes it into v.
func parseChecked(data []byte, v any, check func(*validator, object)) error {
	if err := checkDoc(data, check); err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return Errorf(ReasonSchemaInvalid, "%v", err)
	}
	return nil
}
