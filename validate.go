package amx

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/ANLTD/amx-core/jcs"
)

// The format checks follow schemas/amx-openapi.yaml of the specification;
// where the text of the specification says more, the text wins.

type object = map[string]any

// parseObject reads a JSON document that must be an object. It rejects
// documents that are not I-JSON (duplicate keys, invalid UTF-8), since two
// readers could see different content under one signature.
func parseObject(data []byte) (object, error) {
	v, err := jcs.Parse(data)
	if err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	o, ok := v.(object)
	if !ok {
		return nil, Errorf(ReasonSchemaInvalid, "document is not a JSON object")
	}
	return o, nil
}

// validator collects the problems of one document. A version this package
// does not know is its own error (VERSION_NOT_SUPPORTED) and wins over
// format problems, as in the spec's "Verifying a message".
type validator struct {
	errs        []string
	unsupported *Error
}

func (v *validator) fail(path, format string, a ...any) {
	if path != "" {
		format = path + ": " + format
	}
	v.errs = append(v.errs, fmt.Sprintf(format, a...))
}

// err returns VERSION_NOT_SUPPORTED, else the first problem as
// SCHEMA_INVALID, or nil.
func (v *validator) err() error {
	if v.unsupported != nil {
		return v.unsupported
	}
	if len(v.errs) == 0 {
		return nil
	}
	return Errorf(ReasonSchemaInvalid, "%s", v.errs[0])
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func index(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

// field returns o[key]; a missing required field is a failure.
func (v *validator) field(o object, key, path string, required bool) (any, bool) {
	x, ok := o[key]
	if !ok && required {
		v.fail(join(path, key), "required")
	}
	return x, ok
}

func (v *validator) str(o object, key, path string, required bool) (string, bool) {
	x, ok := v.field(o, key, path, required)
	if !ok {
		return "", false
	}
	s, isStr := x.(string)
	if !isStr {
		v.fail(join(path, key), "must be a string")
		return "", false
	}
	return s, true
}

func (v *validator) obj(o object, key, path string, required bool) (object, bool) {
	x, ok := v.field(o, key, path, required)
	if !ok {
		return nil, false
	}
	m, isObj := x.(object)
	if !isObj {
		v.fail(join(path, key), "must be an object")
		return nil, false
	}
	return m, true
}

func (v *validator) arr(o object, key, path string, required bool, min int) ([]any, bool) {
	x, ok := v.field(o, key, path, required)
	if !ok {
		return nil, false
	}
	a, isArr := x.([]any)
	if !isArr {
		v.fail(join(path, key), "must be an array")
		return nil, false
	}
	if len(a) < min {
		v.fail(join(path, key), "must have at least %d item(s)", min)
	}
	return a, true
}

func (v *validator) integer(o object, key, path string, required bool, min int64) (int64, bool) {
	x, ok := v.field(o, key, path, required)
	if !ok {
		return 0, false
	}
	n, isNum := x.(json.Number)
	if !isNum {
		v.fail(join(path, key), "must be an integer")
		return 0, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		// 1.0 and 1e3 are integers too in JSON Schema.
		f, ferr := strconv.ParseFloat(string(n), 64)
		if ferr != nil || f != float64(int64(f)) {
			v.fail(join(path, key), "must be an integer")
			return 0, false
		}
		i = int64(f)
	}
	if i < min {
		v.fail(join(path, key), "must be at least %d", min)
	}
	return i, true
}

func (v *validator) enum(o object, key, path string, required bool, values ...string) (string, bool) {
	s, ok := v.str(o, key, path, required)
	if ok && !slices.Contains(values, s) {
		v.fail(join(path, key), "unknown value %q", s)
		return s, false
	}
	return s, ok
}

func (v *validator) address(s, path string) {
	if _, err := ParseAddress(s); err != nil {
		v.fail(path, "invalid address %q: %v", s, err)
	}
}

func (v *validator) addressField(o object, key, path string, required bool) {
	if s, ok := v.str(o, key, path, required); ok {
		v.address(s, join(path, key))
	}
}

func (v *validator) timestamp(o object, key, path string, required bool) (time.Time, bool) {
	s, ok := v.str(o, key, path, required)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		v.fail(join(path, key), "not an RFC 3339 timestamp")
		return time.Time{}, false
	}
	return t, true
}

func (v *validator) uri(o object, key, path string, required bool) {
	s, ok := v.str(o, key, path, required)
	if !ok {
		return
	}
	if u, err := url.Parse(s); err != nil || !u.IsAbs() {
		v.fail(join(path, key), "not an absolute URI")
	}
}

func (v *validator) b64(o object, key, path string, required bool) ([]byte, bool) {
	s, ok := v.str(o, key, path, required)
	if !ok {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		v.fail(join(path, key), "not base64")
		return nil, false
	}
	return b, true
}

var (
	uuidRe          = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	versionRe       = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	sha256Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	selectorRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	extensionNameRe = regexp.MustCompile(`^([a-z][a-z0-9-]*|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[A-Za-z0-9][A-Za-z0-9._-]*)$`)
)

// CheckSelector checks the selector of a sending server: one DNS label of
// lowercase letters, digits and inner hyphens, up to 63 characters (spec:
// Sending servers).
func CheckSelector(s string) error {
	if !selectorRe.MatchString(s) {
		return Errorf(ReasonSchemaInvalid, "invalid selector %q: one lowercase DNS label", s)
	}
	return nil
}

// CheckExtensionName checks the name of an extension: a lowercase word
// defined by the specification, or <domain>/<name> (spec: Extension names).
func CheckExtensionName(s string) error {
	if len(s) > 255 || !extensionNameRe.MatchString(s) {
		return fmt.Errorf("invalid extension name %q", s)
	}
	return nil
}

// version checks the version field "v" of a message or status report.
func (v *validator) version(o object) {
	if s, ok := v.str(o, "v", "", true); ok && !slices.Contains(Versions, s) {
		v.unsupported = Errorf(ReasonVersionNotSupported, "version %q is not supported", s)
	}
}

func (v *validator) extensions(o object, key, path string) {
	a, ok := v.arr(o, key, path, false, 0)
	if !ok {
		return
	}
	for i, x := range a {
		s, isStr := x.(string)
		if !isStr {
			v.fail(index(join(path, key), i), "must be a string")
			continue
		}
		if err := CheckExtensionName(s); err != nil {
			v.fail(index(join(path, key), i), "%v", err)
		}
	}
}

// envelope checks a message (spec: Messages).
func (v *validator) envelope(o object) {
	v.version(o)
	if id, ok := v.str(o, "messageId", "", true); ok && !uuidRe.MatchString(id) {
		v.fail("messageId", "not a UUID")
	}
	v.addressField(o, "from", "", true)
	if to, ok := v.arr(o, "to", "", true, 1); ok {
		for i, x := range to {
			s, isStr := x.(string)
			if !isStr {
				v.fail(index("to", i), "must be a string")
				continue
			}
			v.address(s, index("to", i))
		}
	}
	created, hasCreated := v.timestamp(o, "createdAt", "", true)
	if c, ok := v.obj(o, "card", "", false); ok {
		v.card(c, "card")
	}
	_, hasReply := v.str(o, "inReplyTo", "", false)
	if _, ok := v.enum(o, "taskState", "", false, taskStates...); ok && !hasReply {
		v.fail("taskState", "requires inReplyTo")
	}
	tool, hasTool := v.str(o, "tool", "", false)
	if hasTool && tool == "" {
		v.fail("tool", "must not be empty")
	}
	v.extensions(o, "extensions", "")
	v.obj(o, "metadata", "", false)
	v.timestamp(o, "replyBy", "", false)
	v.timestamp(o, "expiresAt", "", false)
	until, hasUntil := v.timestamp(o, "filesAvailableUntil", "", false)

	var text, data, files int
	if parts, ok := v.arr(o, "parts", "", true, 1); ok {
		for i, x := range parts {
			p, isObj := x.(object)
			if !isObj {
				v.fail(index("parts", i), "must be an object")
				continue
			}
			switch v.part(p, index("parts", i)) {
			case "text":
				text++
			case "data":
				data++
			case "url":
				files++
			}
		}
		if text == 0 {
			v.fail("parts", "must contain a text part")
		}
	}
	if hasTool && data != 1 {
		v.fail("parts", "a message with tool must carry exactly one data part, has %d", data)
	}
	if files > 0 {
		if _, ok := o["filesAvailableUntil"]; !ok {
			v.fail("filesAvailableUntil", "required for a message with url parts")
		} else if hasUntil && hasCreated && until.Before(created.Add(MinFilesAvailable)) {
			v.fail("filesAvailableUntil", "must be at least 7 days after createdAt")
		}
	}
	v.signatures(o, true, true)
}

// part checks one part and returns its kind: text, raw, url or data.
func (v *validator) part(p object, path string) string {
	var kinds []string
	for _, k := range []string{"text", "raw", "url", "data"} {
		if _, ok := p[k]; ok {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 {
		v.fail(path, "must have exactly one of text, raw, url, data")
		return ""
	}
	kind := kinds[0]
	switch kind {
	case "text":
		v.str(p, "text", path, true)
	case "raw":
		v.b64(p, "raw", path, true)
	case "url":
		v.uri(p, "url", path, true)
	}
	v.str(p, "mediaType", path, false)
	v.str(p, "filename", path, false)
	md, hasMD := v.obj(p, "metadata", path, false)
	var info object
	var hasInfo bool
	if hasMD {
		info, hasInfo = v.obj(md, "amx", join(path, "metadata"), false)
	}
	if hasInfo {
		ip := join(path, "metadata.amx")
		if s, ok := v.str(info, "sha256", ip, false); ok && !sha256Re.MatchString(s) {
			v.fail(join(ip, "sha256"), "must be 64 lowercase hex characters")
		}
		v.integer(info, "size", ip, false, 0)
		v.uri(info, "schema", ip, false)
	}
	if kind == "url" {
		if !hasInfo {
			v.fail(path, "a url part needs metadata.amx with sha256 and size")
		} else {
			v.field(info, "sha256", join(path, "metadata.amx"), true)
			v.field(info, "size", join(path, "metadata.amx"), true)
		}
	}
	return kind
}

// card checks a sender card (spec: Sender card).
func (v *validator) card(c object, path string) {
	v.str(c, "name", path, true)
	v.str(c, "description", path, false)
	if p, ok := v.obj(c, "provider", path, false); ok {
		v.str(p, "organization", join(path, "provider"), true)
		v.uri(p, "url", join(path, "provider"), true)
	}
	v.uri(c, "iconUrl", path, false)
	v.uri(c, "documentationUrl", path, false)
	v.str(c, "version", path, false)
}

// signatures checks sig; needServer requires a by: server signature.
// With envelope, a server signature may name the selector of a sending
// server (version 0.2 or later); all server signatures name the same one.
func (v *validator) signatures(o object, needServer, envelope bool) {
	sigs, ok := v.arr(o, "sig", "", true, 1)
	if !ok {
		return
	}
	server := false
	var selectors []string
	for i, x := range sigs {
		s, isObj := x.(object)
		path := index("sig", i)
		if !isObj {
			v.fail(path, "must be an object")
			continue
		}
		by, _ := v.enum(s, "by", path, true, string(ByServer), string(ByClient))
		if by == string(ByServer) {
			server = true
		}
		sel, hasSel := v.str(s, "selector", path, false)
		switch {
		case !hasSel:
			if by == string(ByServer) {
				selectors = append(selectors, "")
			}
		case !envelope:
			v.fail(join(path, "selector"), "not used in status reports")
		case by != string(ByServer):
			v.fail(join(path, "selector"), "only in a server signature")
		case CheckSelector(sel) != nil:
			v.fail(join(path, "selector"), "invalid selector %q: one lowercase DNS label", sel)
		case o["v"] == "0.1":
			v.fail(join(path, "selector"), "needs version 0.2 or later")
		default:
			selectors = append(selectors, sel)
		}
		v.str(s, "keyId", path, true)
		v.enum(s, "alg", path, true, AlgMLDSA65)
		v.b64(s, "value", path, true)
	}
	if needServer && !server {
		v.fail("sig", "no server signature")
	}
	for _, sel := range selectors {
		if sel != selectors[0] {
			v.fail("sig", "server signatures name different selectors")
			break
		}
	}
}

// statusReport checks a status report (spec: Status reports).
func (v *validator) statusReport(o object) {
	v.version(o)
	v.str(o, "messageId", "", true)
	v.addressField(o, "recipient", "", true)
	st, _ := v.enum(o, "status", "", true, deliveryStatuses...)
	v.timestamp(o, "at", "", true)
	if _, ok := v.enum(o, "reason", "", false, string(ReasonFileNotAvailable), string(ReasonTooLarge), string(ReasonFileHashMismatch)); !ok {
		if _, present := o["reason"]; !present && st == string(StatusContentExpired) {
			v.fail("reason", "required with content_expired")
		}
	}
	v.signatures(o, true, false)
}

// discovery checks a discovery document (spec: Discovery document).
func (v *validator) discovery(o object) {
	if a, ok := v.arr(o, "amx", "", true, 1); ok {
		for i, x := range a {
			if s, isStr := x.(string); !isStr || !versionRe.MatchString(s) {
				v.fail(index("amx", i), "invalid version")
			}
		}
	}
	v.uri(o, "api", "", true)
	if keys, ok := v.arr(o, "keys", "", true, 1); ok {
		if len(keys) > 2 {
			v.fail("keys", "at most 2 keys")
		}
		for i, x := range keys {
			k, isObj := x.(object)
			path := index("keys", i)
			if !isObj {
				v.fail(path, "must be an object")
				continue
			}
			v.str(k, "id", path, true)
			v.enum(k, "alg", path, true, AlgMLDSA65)
			v.b64(k, "publicKey", path, true)
			v.enum(k, "status", path, true, KeyCurrent, KeyPrevious)
		}
	}
	if l, ok := v.obj(o, "limits", "", true); ok {
		v.integer(l, "messageBytes", "limits", true, MinMessageBytes)
		v.integer(l, "fileBytes", "limits", true, MinFileBytes)
	}
	v.extensions(o, "extensions", "")
}

// inboxInfo checks the answer of GET /inboxes/{address}.
func (v *validator) inboxInfo(o object) {
	v.addressField(o, "address", "", true)
	if c, ok := v.obj(o, "card", "", false); ok {
		v.card(c, "card")
	}
	if keys, ok := v.arr(o, "clientKeys", "", true, 0); ok {
		for i, x := range keys {
			k, isObj := x.(object)
			path := index("clientKeys", i)
			if !isObj {
				v.fail(path, "must be an object")
				continue
			}
			v.str(k, "id", path, true)
			v.enum(k, "alg", path, true, AlgMLDSA65)
			v.b64(k, "publicKey", path, true)
		}
	}
	if tools, ok := v.arr(o, "tools", "", false, 0); ok {
		names := map[string]bool{}
		for i, x := range tools {
			t, isObj := x.(object)
			path := index("tools", i)
			if !isObj {
				v.fail(path, "must be an object")
				continue
			}
			if name, ok := v.str(t, "name", path, true); ok {
				if name == "" {
					v.fail(join(path, "name"), "must not be empty")
				}
				if names[name] {
					v.fail(join(path, "name"), "duplicate tool name %q", name)
				}
				names[name] = true
			}
			v.str(t, "title", path, false)
			v.str(t, "description", path, false)
			for _, key := range []string{"inputSchema", "outputSchema"} {
				if s, ok := v.obj(t, key, path, key == "inputSchema"); ok {
					if typ, _ := s["type"].(string); typ != "object" {
						v.fail(join(path, key), "root type must be object")
					}
				}
			}
		}
	}
}

// deliveryResults checks the 200 answer of POST /messages.
func (v *validator) deliveryResults(o object) {
	results, ok := v.arr(o, "results", "", true, 0)
	if !ok {
		return
	}
	for i, x := range results {
		r, isObj := x.(object)
		path := index("results", i)
		if !isObj {
			v.fail(path, "must be an object")
			continue
		}
		v.addressField(r, "to", path, true)
		st, _ := v.enum(r, "status", path, true, ResultAccepted, ResultRejected)
		if e, ok := v.obj(r, "error", path, st == ResultRejected); ok {
			v.rpcStatus(e, join(path, "error"))
		}
	}
}

// errorBody checks an error answer, {"error": google.rpc.Status}.
func (v *validator) errorBody(o object, path string) {
	if e, ok := v.obj(o, "error", path, true); ok {
		v.rpcStatus(e, join(path, "error"))
	}
}

func (v *validator) rpcStatus(o object, path string) {
	v.integer(o, "code", path, true, 0)
	v.enum(o, "status", path, true, "INVALID_ARGUMENT", "FAILED_PRECONDITION", "UNAUTHENTICATED",
		"PERMISSION_DENIED", "NOT_FOUND", "RESOURCE_EXHAUSTED", "UNAVAILABLE")
	v.str(o, "message", path, true)
	details, ok := v.arr(o, "details", path, true, 1)
	if !ok {
		return
	}
	info := false
	for i, x := range details {
		d, isObj := x.(object)
		dp := index(join(path, "details"), i)
		if !isObj {
			v.fail(dp, "must be an object")
			continue
		}
		typ, _ := v.str(d, "@type", dp, true)
		if typ != errorInfoType {
			continue
		}
		info = true
		if r, ok := v.str(d, "reason", dp, true); ok && !Reason(r).Known() {
			v.fail(join(dp, "reason"), "unknown reason %q", r)
		}
		v.str(d, "domain", dp, true)
		if md, ok := v.obj(d, "metadata", dp, false); ok {
			for k, val := range md {
				if _, isStr := val.(string); !isStr {
					v.fail(join(join(dp, "metadata"), k), "must be a string")
				}
			}
		}
	}
	if !info {
		v.fail(join(path, "details"), "must contain a google.rpc.ErrorInfo")
	}
}
