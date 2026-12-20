package amx

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Version is the version of the specification this package implements.
// New messages and status reports carry it.
const Version = "0.2"

// Versions lists the versions of the specification this package
// understands, for amx in the discovery document. 0.2 only adds to 0.1,
// so messages of 0.1 are still read.
var Versions = []string{"0.1", Version}

// TaskState is an A2A task state (spec: Task state).
type TaskState string

// Task states, the same values as in A2A.
const (
	TaskSubmitted     TaskState = "TASK_STATE_SUBMITTED"
	TaskWorking       TaskState = "TASK_STATE_WORKING"
	TaskInputRequired TaskState = "TASK_STATE_INPUT_REQUIRED"
	TaskAuthRequired  TaskState = "TASK_STATE_AUTH_REQUIRED"
	TaskCompleted     TaskState = "TASK_STATE_COMPLETED"
	TaskFailed        TaskState = "TASK_STATE_FAILED"
	TaskCanceled      TaskState = "TASK_STATE_CANCELED"
	TaskRejected      TaskState = "TASK_STATE_REJECTED"
)

var taskStates = []string{
	string(TaskSubmitted), string(TaskWorking), string(TaskInputRequired), string(TaskAuthRequired),
	string(TaskCompleted), string(TaskFailed), string(TaskCanceled), string(TaskRejected),
}

// Message is one AMX message: the envelope and its parts (spec: Messages).
//
// A message read with ParseMessage keeps the bytes it was read from
// (Raw). Signatures are verified over those bytes, and a server stores
// them as they are. Marshaling the struct gives the same content, perhaps
// written differently; Raw is the document exactly as it was received.
type Message struct {
	V                   string
	MessageID           string
	From                string
	To                  []string
	CreatedAt           time.Time
	Card                *Card
	InReplyTo           string
	TaskState           TaskState
	Tool                string
	Extensions          []string
	Metadata            map[string]json.RawMessage
	ReplyBy             time.Time // zero: not set
	ExpiresAt           time.Time // zero: not set
	FilesAvailableUntil time.Time // zero: not set
	Parts               []Part
	Sig                 []Signature

	// Extra holds fields this version of the specification does not
	// define. They are kept and signed like any other field.
	Extra map[string]json.RawMessage

	raw []byte
}

// Card is the sender card, a subset of the A2A AgentCard (spec: Sender card).
type Card struct {
	Name             string    `json:"name"`
	Description      string    `json:"description,omitempty"`
	Provider         *Provider `json:"provider,omitempty"`
	IconURL          string    `json:"iconUrl,omitempty"`
	DocumentationURL string    `json:"documentationUrl,omitempty"`
	Version          string    `json:"version,omitempty"`
}

// Provider is the organization behind an agent (A2A AgentProvider).
type Provider struct {
	Organization string `json:"organization"`
	URL          string `json:"url"`
}

// PartKind says which content field a part has.
type PartKind string

// Part kinds.
const (
	PartText PartKind = "text"
	PartRaw  PartKind = "raw"
	PartURL  PartKind = "url"
	PartData PartKind = "data"
)

// Part is an A2A Part: exactly one of text, raw, url and data (spec: Parts).
type Part struct {
	Kind      PartKind
	Text      string
	Raw       []byte
	URL       string
	Data      json.RawMessage
	MediaType string
	Filename  string
	// Info is AMX's own data about the part, metadata["amx"].
	Info *PartInfo
	// Metadata holds the other metadata keys, such as extension data.
	Metadata map[string]json.RawMessage
}

// PartInfo is AMX's data about a part (spec: Part data).
type PartInfo struct {
	SHA256 string `json:"sha256,omitempty"`
	Size   *int64 `json:"size,omitempty"`
	Schema string `json:"schema,omitempty"`
}

// TextPart returns a text part.
func TextPart(text string) Part { return Part{Kind: PartText, Text: text} }

// RawPart returns a part with inline bytes.
func RawPart(b []byte, mediaType, filename string) Part {
	return Part{Kind: PartRaw, Raw: b, MediaType: mediaType, Filename: filename}
}

// FilePart returns a url part: a file on the sender server with its
// SHA-256 (lowercase hex) and size.
func FilePart(url, sha256 string, size int64, mediaType, filename string) Part {
	return Part{Kind: PartURL, URL: url, MediaType: mediaType, Filename: filename,
		Info: &PartInfo{SHA256: sha256, Size: &size}}
}

// DataPart returns a data part with v encoded as JSON.
func DataPart(v any, mediaType string) (Part, error) {
	b, err := marshal(v)
	if err != nil {
		return Part{}, err
	}
	return Part{Kind: PartData, Data: b, MediaType: mediaType}, nil
}

func (p Part) kind() PartKind {
	switch {
	case p.Kind != "":
		return p.Kind
	case p.Raw != nil:
		return PartRaw
	case p.URL != "":
		return PartURL
	case p.Data != nil:
		return PartData
	}
	return PartText
}

// MarshalJSON writes the part in A2A form.
func (p Part) MarshalJSON() ([]byte, error) {
	o := map[string]any{}
	switch p.kind() {
	case PartText:
		o["text"] = p.Text
	case PartRaw:
		o["raw"] = base64.StdEncoding.EncodeToString(p.Raw)
	case PartURL:
		o["url"] = p.URL
	case PartData:
		data := p.Data
		if data == nil {
			data = json.RawMessage("null")
		}
		o["data"] = data
	default:
		return nil, fmt.Errorf("amx: unknown part kind %q", p.Kind)
	}
	if p.MediaType != "" {
		o["mediaType"] = p.MediaType
	}
	if p.Filename != "" {
		o["filename"] = p.Filename
	}
	if p.Info != nil || len(p.Metadata) > 0 {
		md := map[string]any{}
		for k, v := range p.Metadata {
			md[k] = v
		}
		if p.Info != nil {
			md["amx"] = p.Info
		}
		o["metadata"] = md
	}
	return marshal(o)
}

// UnmarshalJSON reads a part. It does not check it; ParseMessage does.
func (p *Part) UnmarshalJSON(b []byte) error {
	var w struct {
		Text      *string                    `json:"text"`
		Raw       *string                    `json:"raw"`
		URL       *string                    `json:"url"`
		Data      json.RawMessage            `json:"data"`
		MediaType string                     `json:"mediaType"`
		Filename  string                     `json:"filename"`
		Metadata  map[string]json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	var hasData bool
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err == nil {
		_, hasData = fields["data"]
	}
	*p = Part{MediaType: w.MediaType, Filename: w.Filename}
	switch {
	case w.Text != nil:
		p.Kind, p.Text = PartText, *w.Text
	case w.Raw != nil:
		raw, err := base64.StdEncoding.DecodeString(*w.Raw)
		if err != nil {
			return fmt.Errorf("amx: raw part: %w", err)
		}
		p.Kind, p.Raw = PartRaw, raw
	case w.URL != nil:
		p.Kind, p.URL = PartURL, *w.URL
	case hasData:
		p.Kind, p.Data = PartData, w.Data
	}
	for k, v := range w.Metadata {
		if k == "amx" {
			p.Info = new(PartInfo)
			if err := json.Unmarshal(v, p.Info); err != nil {
				return fmt.Errorf("amx: part metadata.amx: %w", err)
			}
			continue
		}
		if p.Metadata == nil {
			p.Metadata = map[string]json.RawMessage{}
		}
		p.Metadata[k] = v
	}
	return nil
}

// wireMessage is the JSON form of the fields this version defines.
type wireMessage struct {
	V                   string                     `json:"v"`
	MessageID           string                     `json:"messageId"`
	From                string                     `json:"from"`
	To                  []string                   `json:"to"`
	CreatedAt           string                     `json:"createdAt"`
	Card                *Card                      `json:"card,omitempty"`
	InReplyTo           string                     `json:"inReplyTo,omitempty"`
	TaskState           TaskState                  `json:"taskState,omitempty"`
	Tool                string                     `json:"tool,omitempty"`
	Extensions          []string                   `json:"extensions,omitempty"`
	Metadata            map[string]json.RawMessage `json:"metadata,omitempty"`
	ReplyBy             string                     `json:"replyBy,omitempty"`
	ExpiresAt           string                     `json:"expiresAt,omitempty"`
	FilesAvailableUntil string                     `json:"filesAvailableUntil,omitempty"`
	Parts               []Part                     `json:"parts"`
	Sig                 []Signature                `json:"sig,omitempty"`
}

var messageFields = []string{"v", "messageId", "from", "to", "createdAt", "card", "inReplyTo", "taskState",
	"tool", "extensions", "metadata", "replyBy", "expiresAt", "filesAvailableUntil", "parts", "sig"}

// TimeFormat is how this package writes times: RFC 3339 in UTC with
// milliseconds, as in the specification's examples.
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// FormatTime writes t in TimeFormat, in UTC. The zero time gives "".
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(TimeFormat)
}

// MarshalJSON writes the message, with Extra fields.
func (m *Message) MarshalJSON() ([]byte, error) {
	w := wireMessage{
		V: m.V, MessageID: m.MessageID, From: m.From, To: m.To, CreatedAt: FormatTime(m.CreatedAt),
		Card: m.Card, InReplyTo: m.InReplyTo, TaskState: m.TaskState, Tool: m.Tool,
		Extensions: m.Extensions, Metadata: m.Metadata, ReplyBy: FormatTime(m.ReplyBy),
		ExpiresAt: FormatTime(m.ExpiresAt), FilesAvailableUntil: FormatTime(m.FilesAvailableUntil),
		Parts: m.Parts, Sig: m.Sig,
	}
	return marshalWithExtra(w, m.Extra, messageFields)
}

// Raw returns the bytes the message was read from by ParseMessage, or nil
// for a message built in code.
func (m *Message) Raw() []byte { return m.raw }

// Bytes returns the message as JSON: Raw if the message was read, the
// marshaled struct otherwise.
func (m *Message) Bytes() ([]byte, error) {
	if m.raw != nil {
		return m.raw, nil
	}
	return marshal(m)
}

// ParseMessage reads a message and checks it, in the first two steps of
// the spec's "Verifying a message": the version (VERSION_NOT_SUPPORTED) and the format
// (SCHEMA_INVALID). The size limit (TOO_LARGE) is the caller's, since it
// applies before the body is read. Errors are *Error.
func ParseMessage(data []byte) (*Message, error) {
	o, err := parseObject(data)
	if err != nil {
		return nil, err
	}
	if v, ok := o["v"].(string); ok && !slices.Contains(Versions, v) {
		return nil, Errorf(ReasonVersionNotSupported, "version %q is not supported", v)
	}
	val := &validator{}
	val.envelope(o)
	if err := val.err(); err != nil {
		return nil, err
	}
	var w wireMessage
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	m := &Message{
		V: w.V, MessageID: w.MessageID, From: w.From, To: w.To, Card: w.Card, InReplyTo: w.InReplyTo,
		TaskState: w.TaskState, Tool: w.Tool, Extensions: w.Extensions, Metadata: w.Metadata,
		Parts: w.Parts, Sig: w.Sig, raw: bytes.Clone(data),
	}
	m.CreatedAt, _ = time.Parse(time.RFC3339Nano, w.CreatedAt)
	m.ReplyBy = parseOptionalTime(w.ReplyBy)
	m.ExpiresAt = parseOptionalTime(w.ExpiresAt)
	m.FilesAvailableUntil = parseOptionalTime(w.FilesAvailableUntil)
	m.Extra, err = extraFields(data, messageFields)
	if err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	return m, nil
}

// Validate checks a message built in code, as ParseMessage checks a
// received one.
func (m *Message) Validate() error {
	b, err := m.Bytes()
	if err != nil {
		return err
	}
	_, err = ParseMessage(b)
	return err
}

func parseOptionalTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// marshal is json.Marshal without HTML escaping.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// marshalWithExtra marshals w and adds the extra fields that are not
// among known.
func marshalWithExtra(w any, extra map[string]json.RawMessage, known []string) ([]byte, error) {
	b, err := marshal(w)
	if err != nil || len(extra) == 0 {
		return b, err
	}
	var o map[string]json.RawMessage
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, err
	}
	for k, v := range extra {
		if !slices.Contains(known, k) {
			o[k] = v
		}
	}
	return marshal(o)
}

// extraFields returns the top-level fields of data that are not known.
func extraFields(data []byte, known []string) (map[string]json.RawMessage, error) {
	var o map[string]json.RawMessage
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, err
	}
	var extra map[string]json.RawMessage
	for k, v := range o {
		if slices.Contains(known, k) {
			continue
		}
		if extra == nil {
			extra = map[string]json.RawMessage{}
		}
		extra[k] = v
	}
	return extra, nil
}

// DecodeMessage reads a message without checking it, for a message that
// is still to be completed and signed, such as one an agent hands to its
// own server. Call Validate after signing.
func DecodeMessage(data []byte) (*Message, error) {
	var w wireMessage
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, err
	}
	m := &Message{
		V: w.V, MessageID: w.MessageID, From: w.From, To: w.To, Card: w.Card, InReplyTo: w.InReplyTo,
		TaskState: w.TaskState, Tool: w.Tool, Extensions: w.Extensions, Metadata: w.Metadata,
		Parts: w.Parts, Sig: w.Sig,
	}
	for _, f := range []struct {
		s string
		t *time.Time
	}{{w.CreatedAt, &m.CreatedAt}, {w.ReplyBy, &m.ReplyBy}, {w.ExpiresAt, &m.ExpiresAt}, {w.FilesAvailableUntil, &m.FilesAvailableUntil}} {
		if f.s == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, f.s)
		if err != nil {
			return nil, fmt.Errorf("amx: invalid time %q", f.s)
		}
		*f.t = t
	}
	extra, err := extraFields(data, messageFields)
	if err != nil {
		return nil, err
	}
	m.Extra = extra
	return m, nil
}

// NewMessageID returns a new random message ID: a UUID version 7
// (RFC 9562), which starts with the time so IDs sort by creation.
func NewMessageID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ms := uint64(time.Now().UnixMilli())
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = b[6]&0x0f | 0x70 // version 7
	b[8] = b[8]&0x3f | 0x80 // variant
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
