// Package inbound serves the AMX server API to other servers:
// POST /messages, GET /files/{id}, POST /status, GET /inboxes/{address}
// and /.well-known/amx.json. It checks every request in the order of the
// specification and asks the Provider for everything it stores.
package inbound

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
)

// Provider is what the server that embeds this package does: it knows its
// mailboxes and acceptance rules, stores messages and files and records
// status reports. Errors it returns as *amx.Error go to the other server
// as they are; any other error is answered as TEMPORARY_FAILURE.
type Provider interface {
	// Check sorts the recipients of a message whose signatures and age
	// are already checked. It returns Duplicate when this server already
	// accepted the pair (m.From, m.MessageID) (spec: Accepted once), and one
	// RecipientCheck for every address in m.To that this server serves.
	Check(ctx context.Context, m *amx.Message) (*Check, error)

	// Store stores the message for the accepted recipients and hands it
	// to their agents. m.Raw() is the message as signed: store those
	// bytes. Store must keep the pair (m.From, m.MessageID) for at least
	// amx.AcceptedRetention and store a pair only once, even if two
	// deliveries of the same message arrive at the same time.
	Store(ctx context.Context, m *amx.Message, recipients []string) error

	// Inbox returns the public information of a mailbox of this server,
	// or an *amx.Error with UNKNOWN_RECIPIENT.
	Inbox(ctx context.Context, address string) (*amx.InboxInfo, error)

	// File opens a file of a message this server sent, by the ID in its
	// URL, or returns an *amx.Error with FILE_NOT_AVAILABLE when it does
	// not exist or its filesAvailableUntil has passed.
	File(ctx context.Context, id string) (*File, error)

	// Status records a verified status report about a message this
	// server sent. A repeated report must give the same answer.
	Status(ctx context.Context, r *amx.StatusReport) error
}

// Check is the answer of Provider.Check.
type Check struct {
	// Duplicate is true when the message was already accepted.
	Duplicate bool
	// Recipients are the recipients this server serves. Addresses of
	// other servers are left out.
	Recipients []RecipientCheck
}

// RecipientCheck says whether one recipient takes the message.
type RecipientCheck struct {
	To string
	// Error is nil when the recipient takes the message, otherwise
	// UNKNOWN_RECIPIENT or POLICY_REJECTED (or another reason).
	Error *amx.Error
}

// File is a file to send for GET /files/{id}.
type File struct {
	Body io.ReadCloser
	// Size is the size in bytes, or -1 when unknown.
	Size      int64
	MediaType string
}

// Server serves the AMX server API. Provider, Resolver and Discovery are
// required.
type Server struct {
	Provider Provider
	// Resolver finds the servers of senders to verify their signatures.
	Resolver *discovery.Resolver
	// Discovery is this server's discovery document, served at
	// /.well-known/amx.json. Its limits apply to incoming requests.
	Discovery *amx.Discovery
	// Now is the clock. Default time.Now.
	Now func() time.Time
	// Log receives problems of this server (not of the other side).
	// Default slog.Default().
	Log *slog.Logger
}

const maxStatusBytes = 64 << 10

// Handler returns the server API, with paths relative to the api base URL
// of the discovery document: mount it under that path, for example with
// http.StripPrefix("/amx", s.Handler()).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /messages", s.messages)
	mux.HandleFunc("GET /files/{id}", s.files)
	mux.HandleFunc("POST /status", s.status)
	mux.HandleFunc("GET /inboxes/{address}", s.inboxes)
	return mux
}

// WellKnownHandler serves the discovery document. Mount it at
// /.well-known/amx.json of the server's host.
func (s *Server) WellKnownHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "max-age=3600")
		writeJSON(w, http.StatusOK, s.Discovery)
	})
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Receive runs the checks of POST /messages on a message body and stores
// the message (spec: Verifying a message, steps 1 to 6). It returns the
// results per recipient, or an *amx.Error that rejects the whole request.
// The HTTP handler calls it; it is exported for servers that get
// messages another way.
func (s *Server) Receive(ctx context.Context, body []byte) (*amx.DeliveryResults, *amx.Error) {
	// 1, 2. Version and format.
	m, err := amx.ParseMessage(body)
	if err != nil {
		return nil, amx.AsError(err)
	}
	// 3. Server signature, with the keys of the server of the sender's
	// domain, or of the sending server its selector names.
	if e := s.verifyServer(ctx, m); e != nil {
		return nil, e
	}
	// 4. Client signature, with the client keys of the sender's mailbox,
	// asked from the same server.
	if e := s.verifyClient(ctx, m); e != nil {
		return nil, e
	}
	// 5. Repeat and age.
	check, err := s.Provider.Check(ctx, m)
	if err != nil {
		return nil, s.providerError("check", err)
	}
	res := &amx.DeliveryResults{Results: []amx.Result{}}
	if check.Duplicate {
		for _, r := range check.Recipients {
			res.Results = append(res.Results, amx.Accepted(r.To))
		}
		return res, nil
	}
	if err := m.CheckAge(s.now()); err != nil {
		return nil, amx.AsError(err)
	}
	// 6. Each recipient.
	var accepted []string
	for _, r := range check.Recipients {
		if r.Error != nil {
			res.Results = append(res.Results, amx.Rejected(r.To, r.Error.With("recipient", r.To)))
			continue
		}
		accepted = append(accepted, r.To)
		res.Results = append(res.Results, amx.Accepted(r.To))
	}
	if len(accepted) > 0 {
		if err := s.Provider.Store(ctx, m, accepted); err != nil {
			return nil, s.providerError("store", err)
		}
	}
	return res, nil
}

func (s *Server) verifyServer(ctx context.Context, m *amx.Message) *amx.Error {
	domain, selector := amx.DomainOf(m.From), m.ServerSelector()
	srv, err := s.Resolver.Server(ctx, domain, selector)
	if err != nil {
		return discoveryFailure(domain, err)
	}
	err = m.VerifyServer(srv.Keys)
	if errors.Is(err, amx.ErrUnknownKey) {
		// The sender may have changed keys: fetch its document again once.
		if srv, err = s.Resolver.RefreshServer(ctx, domain, selector); err != nil {
			return discoveryFailure(domain, err)
		}
		err = m.VerifyServer(srv.Keys)
	}
	if err != nil {
		return amx.AsError(err)
	}
	return nil
}

func (s *Server) verifyClient(ctx context.Context, m *amx.Message) *amx.Error {
	if !m.HasClientSignature() {
		return nil
	}
	keys := func(force bool) ([]amx.PublicKey, *amx.Error) {
		inbox := s.Resolver.Inbox
		if force {
			inbox = s.Resolver.RefreshInbox
		}
		info, err := inbox(ctx, m.From, m.ServerSelector())
		if err != nil {
			var e *amx.Error
			if errors.As(err, &e) {
				return nil, amx.Errorf(amx.ReasonSignatureInvalid, "sender mailbox: %s", e.Message)
			}
			return nil, discoveryFailure(amx.DomainOf(m.From), err)
		}
		k, err := info.PublicKeys()
		if err != nil {
			return nil, amx.Errorf(amx.ReasonSignatureInvalid, "%v", err)
		}
		return k, nil
	}
	k, e := keys(false)
	if e != nil {
		return e
	}
	err := m.VerifyClient(k)
	if errors.Is(err, amx.ErrUnknownKey) {
		if k, e = keys(true); e != nil {
			return e
		}
		err = m.VerifyClient(k)
	}
	if err != nil {
		return amx.AsError(err)
	}
	return nil
}

// discoveryFailure: when the sender's server cannot be reached the sender
// can retry later; when it publishes nothing valid the signature cannot
// be verified.
func discoveryFailure(domain string, err error) *amx.Error {
	if discovery.IsTemporary(err) {
		return amx.Temporary(time.Minute, "cannot reach the server of %s: %v", domain, err)
	}
	return amx.Errorf(amx.ReasonSignatureInvalid, "no valid AMX server for %s: %v", domain, err)
}

func (s *Server) providerError(op string, err error) *amx.Error {
	var e *amx.Error
	if errors.As(err, &e) {
		return e
	}
	s.log().Error("amx provider failed", "op", op, "err", err)
	return amx.Temporary(time.Minute, "temporary failure, retry later")
}

func (s *Server) messages(w http.ResponseWriter, r *http.Request) {
	limit := s.Discovery.Limits.MessageBytes
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, amx.Errorf(amx.ReasonTooLarge, "message is larger than %d bytes", limit))
			return
		}
		writeError(w, amx.Errorf(amx.ReasonSchemaInvalid, "cannot read the body: %v", err))
		return
	}
	res, e := s.Receive(r.Context(), body)
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStatusBytes))
	if err != nil {
		writeError(w, amx.Errorf(amx.ReasonSchemaInvalid, "status report too large or unreadable"))
		return
	}
	if e := s.ReceiveStatus(r.Context(), body); e != nil {
		writeError(w, e)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ReceiveStatus checks a status report (spec: Verifying a status report) and
// passes it to Provider.Status.
func (s *Server) ReceiveStatus(ctx context.Context, body []byte) *amx.Error {
	rep, err := amx.ParseStatusReport(body)
	if err != nil {
		return amx.AsError(err)
	}
	domain := amx.DomainOf(rep.Recipient)
	srv, err := s.Resolver.Server(ctx, domain, "")
	if err != nil {
		return discoveryFailure(domain, err)
	}
	err = rep.Verify(srv.Keys)
	if errors.Is(err, amx.ErrUnknownKey) {
		if srv, err = s.Resolver.RefreshServer(ctx, domain, ""); err != nil {
			return discoveryFailure(domain, err)
		}
		err = rep.Verify(srv.Keys)
	}
	if err != nil {
		return amx.AsError(err)
	}
	if err := s.Provider.Status(ctx, rep); err != nil {
		return s.providerError("status", err)
	}
	return nil
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) {
	f, err := s.Provider.File(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, s.providerError("file", err))
		return
	}
	defer f.Body.Close()
	ct := f.MediaType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if f.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, f.Body); err != nil {
		s.log().Warn("amx file download interrupted", "err", err)
	}
}

func (s *Server) inboxes(w http.ResponseWriter, r *http.Request) {
	addr := r.PathValue("address")
	if _, err := amx.ParseAddress(addr); err != nil {
		writeError(w, amx.Errorf(amx.ReasonUnknownRecipient, "no such mailbox"))
		return
	}
	info, err := s.Provider.Inbox(r.Context(), addr)
	if err != nil {
		writeError(w, s.providerError("inbox", err))
		return
	}
	w.Header().Set("Cache-Control", "max-age=300")
	writeJSON(w, http.StatusOK, info)
}

// WriteError writes an AMX error answer, with Retry-After for temporary
// errors.
func WriteError(w http.ResponseWriter, e *amx.Error) { writeError(w, e) }

func writeError(w http.ResponseWriter, e *amx.Error) {
	if e.Reason.Temporary() {
		retry := e.RetryAfter
		if retry <= 0 {
			retry = time.Minute
		}
		w.Header().Set("Retry-After", strconv.Itoa(int((retry+time.Second-1)/time.Second)))
	}
	code := e.Reason.HTTPStatus()
	if code == 0 {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, e.Body())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
