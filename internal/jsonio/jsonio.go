// Package jsonio writes JSON the way every package of this module does:
// without HTML escaping, so that <, > and & stay as they are in signed
// documents and answers.
package jsonio

import (
	"bytes"
	"encoding/json"
	"net/http"
)

// Marshal is json.Marshal without HTML escaping.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Write answers with v as JSON and the status code.
func Write(w http.ResponseWriter, code int, v any) {
	b, err := Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}
