package amx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
)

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

// parseTime reads an RFC 3339 time. "" gives the zero time.
func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("amx: invalid time %q", s)
	}
	return t, nil
}

// jsonFields returns the JSON names of the fields of struct T, from their
// json tags, so that a document type lists its fields in one place.
func jsonFields[T any]() []string {
	t := reflect.TypeFor[T]()
	names := make([]string, 0, t.NumField())
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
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
