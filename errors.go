package amx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Reason is the reason of an AMX error, the ErrorInfo.reason of A2A
// (spec: Errors, section Reasons).
type Reason string

// Error reasons of AMX v0.1.
const (
	ReasonSchemaInvalid       Reason = "SCHEMA_INVALID"
	ReasonTooLarge            Reason = "TOO_LARGE"
	ReasonExpired             Reason = "EXPIRED"
	ReasonVersionNotSupported Reason = "VERSION_NOT_SUPPORTED"
	ReasonSignatureInvalid    Reason = "SIGNATURE_INVALID"
	ReasonPolicyRejected      Reason = "POLICY_REJECTED"
	ReasonUnknownRecipient    Reason = "UNKNOWN_RECIPIENT"
	ReasonFileNotAvailable    Reason = "FILE_NOT_AVAILABLE"
	ReasonRateLimited         Reason = "RATE_LIMITED"
	ReasonTemporaryFailure    Reason = "TEMPORARY_FAILURE"
	ReasonFileHashMismatch    Reason = "FILE_HASH_MISMATCH"
	errorInfoType                    = "type.googleapis.com/google.rpc.ErrorInfo"
	errorDomain                      = "amx"
)

var reasonHTTP = map[Reason]struct {
	code   int
	status string
}{
	ReasonSchemaInvalid:       {http.StatusBadRequest, "INVALID_ARGUMENT"},
	ReasonTooLarge:            {http.StatusBadRequest, "INVALID_ARGUMENT"},
	ReasonExpired:             {http.StatusBadRequest, "FAILED_PRECONDITION"},
	ReasonVersionNotSupported: {http.StatusBadRequest, "FAILED_PRECONDITION"},
	ReasonSignatureInvalid:    {http.StatusUnauthorized, "UNAUTHENTICATED"},
	ReasonPolicyRejected:      {http.StatusForbidden, "PERMISSION_DENIED"},
	ReasonUnknownRecipient:    {http.StatusNotFound, "NOT_FOUND"},
	ReasonFileNotAvailable:    {http.StatusNotFound, "NOT_FOUND"},
	ReasonRateLimited:         {http.StatusTooManyRequests, "RESOURCE_EXHAUSTED"},
	ReasonTemporaryFailure:    {http.StatusServiceUnavailable, "UNAVAILABLE"},
}

// Known reports whether r is a reason defined by AMX v0.1.
func (r Reason) Known() bool {
	_, ok := reasonHTTP[r]
	return ok || r == ReasonFileHashMismatch
}

// Temporary reports whether the sender retries a request rejected with r.
// Only RATE_LIMITED and TEMPORARY_FAILURE are temporary.
func (r Reason) Temporary() bool {
	return r == ReasonRateLimited || r == ReasonTemporaryFailure
}

// HTTPStatus is the HTTP status code that goes with r, or 0 for
// FILE_HASH_MISMATCH, which is used only in status reports.
func (r Reason) HTTPStatus() int { return reasonHTTP[r].code }

// RPCStatus is the google.rpc status name that goes with r.
func (r Reason) RPCStatus() string { return reasonHTTP[r].status }

// Error is an AMX error: a reason, a text for people and optional string
// metadata, such as the recipient or the key ID.
type Error struct {
	Reason   Reason
	Message  string
	Metadata map[string]string
	// RetryAfter goes into the Retry-After header of a temporary error
	// (RATE_LIMITED, TEMPORARY_FAILURE). It is not part of the body.
	RetryAfter time.Duration

	cause error
}

// Temporary returns a TEMPORARY_FAILURE error with a Retry-After.
func Temporary(retryAfter time.Duration, format string, a ...any) *Error {
	e := Errorf(ReasonTemporaryFailure, format, a...)
	e.RetryAfter = retryAfter
	return e
}

// AsError returns the *Error in err's chain, or wraps err as
// TEMPORARY_FAILURE: an error that is not an AMX error is a problem of
// this server, and the other side may retry.
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return Temporary(time.Minute, "%v", err)
}

// Errorf returns an *Error with the given reason and message.
func Errorf(reason Reason, format string, a ...any) *Error {
	return &Error{Reason: reason, Message: fmt.Sprintf(format, a...)}
}

func (e *Error) Error() string { return string(e.Reason) + ": " + e.Message }

// Unwrap returns the cause, such as ErrUnknownKey.
func (e *Error) Unwrap() error { return e.cause }

// With returns a copy of e with one more metadata value.
func (e *Error) With(key, value string) *Error {
	c := *e
	c.Metadata = make(map[string]string, len(e.Metadata)+1)
	for k, v := range e.Metadata {
		c.Metadata[k] = v
	}
	c.Metadata[key] = value
	return &c
}

// ReasonOf returns the reason of an *Error in err's chain, or "".
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// Status is a google.rpc.Status, the error object of A2A and AMX.
type Status struct {
	Code    int         `json:"code"`
	Status  string      `json:"status"`
	Message string      `json:"message"`
	Details []ErrorInfo `json:"details"`
}

// ErrorInfo is a google.rpc.ErrorInfo.
type ErrorInfo struct {
	Type     string            `json:"@type"`
	Reason   Reason            `json:"reason"`
	Domain   string            `json:"domain"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ErrorBody is the body of an error answer: {"error": Status}.
type ErrorBody struct {
	Error Status `json:"error"`
}

// Status returns e as a google.rpc.Status.
func (e *Error) Status() Status {
	return Status{
		Code:    e.Reason.HTTPStatus(),
		Status:  e.Reason.RPCStatus(),
		Message: e.Message,
		Details: []ErrorInfo{{Type: errorInfoType, Reason: e.Reason, Domain: errorDomain, Metadata: e.Metadata}},
	}
}

// Body returns e as the body of an error answer.
func (e *Error) Body() ErrorBody { return ErrorBody{Error: e.Status()} }

// AsError returns the AMX error carried by s: the reason of its ErrorInfo
// with domain "amx". The reason is empty if there is none.
func (s Status) AsError() *Error {
	e := &Error{Message: s.Message}
	for _, d := range s.Details {
		if d.Type == errorInfoType && d.Domain == errorDomain {
			e.Reason, e.Metadata = d.Reason, d.Metadata
			break
		}
	}
	return e
}

// ParseErrorBody reads an error answer and checks its format.
func ParseErrorBody(data []byte) (*ErrorBody, error) {
	doc, err := parseObject(data)
	if err != nil {
		return nil, err
	}
	v := &validator{}
	v.errorBody(doc, "")
	if err := v.err(); err != nil {
		return nil, err
	}
	var b ErrorBody
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, Errorf(ReasonSchemaInvalid, "%v", err)
	}
	return &b, nil
}
