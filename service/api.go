package service

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
	"github.com/ANLTD/amx-core/outbound"
)

const maxRequestBytes = 8 << 20

func (s *Service) auth(h http.HandlerFunc) http.Handler {
	want := []byte("Bearer " + s.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, errorBody{Error: &apiError{Reason: "UNAUTHORIZED", Message: "wrong or missing token"}})
			return
		}
		h(w, r)
	})
}

type errorBody struct {
	Error *apiError `json:"error"`
}

// fail answers an internal API request with an error: 400 for a request
// the provider must fix, 503 with Retry-After for a temporary problem.
func fail(w http.ResponseWriter, code int, e *amx.Error) {
	if e.Reason.Temporary() {
		code = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", strconv.Itoa(max(int(e.RetryAfter/time.Second), 1)))
	}
	writeJSON(w, code, errorBody{Error: toAPIError(e)})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, amx.Errorf(amx.ReasonSchemaInvalid, "request: %v", err))
		return false
	}
	return true
}

// Attempt says which attempt of a send this is.
type attempt struct {
	// Attempt is 1 for the first attempt, 2 for the first retry, ...
	Attempt int `json:"attempt"`
	// FirstAttemptAt is when the first attempt was made. Default: now.
	FirstAttemptAt *time.Time `json:"firstAttemptAt"`
}

func (a attempt) normalize(now time.Time) (int, time.Time) {
	n, first := max(a.Attempt, 1), now
	if a.FirstAttemptAt != nil && !a.FirstAttemptAt.IsZero() {
		first = *a.FirstAttemptAt
	}
	return n, first
}

type sendRequest struct {
	Message    json.RawMessage `json:"message"`
	Recipients []string        `json:"recipients"`
	// Selector makes this service sign as a sending server of the domain
	// of from (spec: Sending servers): the domain has the record
	// <selector>._amx.<domain> pointing to this server. Empty: this
	// service is the server of that domain.
	Selector string `json:"selector"`
	attempt
}

// RecipientResult is the outcome of a send for one recipient.
type recipientResult struct {
	To string `json:"to"`
	// Server is the recipient server.
	Server string `json:"server,omitempty"`
	// Status: accepted, rejected (final) or pending (send again at retryAt).
	Status string    `json:"status"`
	Error  *apiError `json:"error,omitempty"`
}

type sendAnswer struct {
	// Message is the signed message as sent. Store it and send it again
	// as it is for a retry.
	Message    json.RawMessage   `json:"message"`
	Recipients []recipientResult `json:"recipients"`
	// RetryAt is when to send again to the pending recipients, with
	// attempt + 1. Null when none is pending.
	RetryAt *time.Time `json:"retryAt"`
	Attempt int        `json:"attempt"`
}

// send signs a message (unless it already has a server signature) and
// delivers it, one attempt per recipient server.
func (s *Service) send(w http.ResponseWriter, r *http.Request) {
	var req sendRequest
	if !decode(w, r, &req) {
		return
	}
	now := s.cfg.Now()
	m, err := amx.DecodeMessage(req.Message)
	if err != nil {
		fail(w, http.StatusBadRequest, amx.Errorf(amx.ReasonSchemaInvalid, "message: %v", err))
		return
	}
	if !hasServerSignature(m) {
		if m.V == "" {
			m.V = amx.Version
		}
		if m.MessageID == "" {
			m.MessageID = amx.NewMessageID()
		}
		if m.CreatedAt.IsZero() {
			m.CreatedAt = now
		}
		var err error
		if req.Selector != "" {
			err = m.SignAsSendingServer(req.Selector, s.cfg.Key)
		} else {
			err = m.Sign(amx.ByServer, s.cfg.Key)
		}
		if err != nil {
			fail(w, http.StatusBadRequest, amx.AsError(err))
			return
		}
	}
	signedBytes, err := m.Bytes()
	if err == nil {
		m, err = amx.ParseMessage(signedBytes)
	}
	if err != nil {
		fail(w, http.StatusBadRequest, amx.AsError(err))
		return
	}
	n, first := req.attempt.normalize(now)

	ans := sendAnswer{Message: signedBytes, Recipients: []recipientResult{}, Attempt: n}
	var retryAfter time.Duration
	var pending []int
	for _, d := range s.sender.Deliver(r.Context(), m, req.Recipients...) {
		for _, to := range d.Recipients {
			rr := recipientResult{To: to, Server: d.Host}
			switch {
			case d.Temporary():
				rr.Status, rr.Error = "pending", toAPIError(d.Err)
				retryAfter = max(retryAfter, d.Err.RetryAfter)
				pending = append(pending, len(ans.Recipients))
			case d.Err != nil:
				rr.Status, rr.Error = "rejected", toAPIError(d.Err)
			default:
				for _, res := range d.Results {
					if amx.SameAddress(res.To, to) {
						rr.Status = res.Status
						if res.Error != nil {
							rr.Error = toAPIError(res.Error.AsError())
						}
					}
				}
			}
			ans.Recipients = append(ans.Recipients, rr)
		}
	}
	if len(pending) > 0 {
		if next, ok := outbound.Retry(first, now, n, retryAfter); ok {
			ans.RetryAt = &next
		} else {
			for _, i := range pending {
				ans.Recipients[i].Status = "rejected"
				ans.Recipients[i].Error.Message = "gave up after 3 days: " + ans.Recipients[i].Error.Message
			}
		}
	}
	writeJSON(w, http.StatusOK, ans)
}

func hasServerSignature(m *amx.Message) bool {
	for _, sig := range m.Sig {
		if sig.By == amx.ByServer {
			return true
		}
	}
	return false
}

type statusSendRequest struct {
	// Report is the status report; v, at and sig are filled in.
	Report json.RawMessage `json:"report"`
	// Sender is the from address (or domain) of the reported message:
	// the report goes to the server of its domain.
	Sender string `json:"sender"`
	// Selector is the selector of the reported message (the store webhook
	// gives it): the report goes to the sending server
	// <selector>._amx.<domain> that signed it.
	Selector string `json:"selector"`
	attempt
}

type statusSendAnswer struct {
	Report json.RawMessage `json:"report"`
	// Status: sent, rejected (final) or pending (send again at retryAt).
	Status  string     `json:"status"`
	Error   *apiError  `json:"error,omitempty"`
	RetryAt *time.Time `json:"retryAt"`
	Attempt int        `json:"attempt"`
}

// sendStatus signs a status report (unless it is signed) and sends it to
// the server that signed the reported message.
func (s *Service) sendStatus(w http.ResponseWriter, r *http.Request) {
	var req statusSendRequest
	if !decode(w, r, &req) {
		return
	}
	now := s.cfg.Now()
	var rep amx.StatusReport
	var fields struct {
		V         string          `json:"v"`
		MessageID string          `json:"messageId"`
		Recipient string          `json:"recipient"`
		Status    string          `json:"status"`
		At        *time.Time      `json:"at"`
		Reason    string          `json:"reason"`
		Sig       []amx.Signature `json:"sig"`
	}
	if err := json.Unmarshal(req.Report, &fields); err != nil {
		fail(w, http.StatusBadRequest, amx.Errorf(amx.ReasonSchemaInvalid, "report: %v", err))
		return
	}
	rep = amx.StatusReport{V: fields.V, MessageID: fields.MessageID, Recipient: fields.Recipient,
		Status: amx.DeliveryStatus(fields.Status), Reason: amx.Reason(fields.Reason), Sig: fields.Sig, At: now}
	if fields.At != nil {
		rep.At = *fields.At
	}
	if rep.V == "" {
		rep.V = amx.Version
	}
	if len(rep.Sig) == 0 {
		if err := rep.Sign(s.cfg.Key); err != nil {
			fail(w, http.StatusBadRequest, amx.AsError(err))
			return
		}
	}
	b, err := rep.Bytes()
	if err == nil {
		_, err = amx.ParseStatusReport(b)
	}
	if err != nil {
		fail(w, http.StatusBadRequest, amx.AsError(err))
		return
	}
	domain := req.Sender
	if strings.Contains(domain, "@@") {
		domain = amx.DomainOf(domain)
	}
	if amx.CheckDomain(domain) != nil {
		fail(w, http.StatusBadRequest, amx.Errorf(amx.ReasonSchemaInvalid, "sender: not an address or domain"))
		return
	}
	if req.Selector != "" {
		if err := amx.CheckSelector(req.Selector); err != nil {
			fail(w, http.StatusBadRequest, amx.AsError(err))
			return
		}
	}
	n, first := req.attempt.normalize(now)
	ans := statusSendAnswer{Report: b, Status: "sent", Attempt: n}
	if e := s.sender.SendStatus(r.Context(), &rep, domain, req.Selector); e != nil {
		ans.Status, ans.Error = "rejected", toAPIError(e)
		if e.Reason.Temporary() {
			if next, ok := outbound.Retry(first, now, n, e.RetryAfter); ok {
				ans.Status, ans.RetryAt = "pending", &next
			}
		}
	}
	writeJSON(w, http.StatusOK, ans)
}

type fetchRequest struct {
	// Message is the received message, as the store webhook got it.
	Message json.RawMessage `json:"message"`
	// Part is the index of a url part in message.parts.
	Part int `json:"part"`
}

// fetchFile downloads a file of a received message from the sender
// server, checks it and returns its bytes. A final failure is 422 with
// the reason for content_expired; a temporary one is 503.
func (s *Service) fetchFile(w http.ResponseWriter, r *http.Request) {
	var req fetchRequest
	if !decode(w, r, &req) {
		return
	}
	m, err := amx.ParseMessage(req.Message)
	if err != nil {
		fail(w, http.StatusBadRequest, amx.AsError(err))
		return
	}
	if req.Part < 0 || req.Part >= len(m.Parts) || m.Parts[req.Part].Kind != amx.PartURL {
		fail(w, http.StatusBadRequest, amx.Errorf(amx.ReasonSchemaInvalid, "part %d is not a url part", req.Part))
		return
	}
	p := m.Parts[req.Part]
	tmp, err := os.CreateTemp("", "amx-file-*")
	if err != nil {
		fail(w, http.StatusServiceUnavailable, amx.Temporary(time.Minute, "no temporary space"))
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if e := s.sender.FetchFile(r.Context(), m, p, s.cfg.Limits.FileBytes, tmp); e != nil {
		fail(w, http.StatusUnprocessableEntity, e)
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		fail(w, http.StatusServiceUnavailable, amx.Temporary(time.Minute, "%v", err))
		return
	}
	ct := p.MediaType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(*p.Info.Size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, tmp)
}

// inbox reads the public information of a mailbox on another server.
func (s *Service) inbox(w http.ResponseWriter, r *http.Request) {
	info, err := s.cfg.Resolver.Inbox(r.Context(), r.PathValue("address"), false)
	if err != nil {
		var e *amx.Error
		if errors.As(err, &e) {
			fail(w, http.StatusNotFound, e)
			return
		}
		if discovery.IsTemporary(err) {
			fail(w, http.StatusServiceUnavailable, amx.Temporary(time.Minute, "%v", err))
			return
		}
		fail(w, http.StatusNotFound, amx.Errorf(amx.ReasonUnknownRecipient, "%v", err))
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}
