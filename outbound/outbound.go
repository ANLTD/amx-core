// Package outbound makes the requests an AMX server sends to other
// servers: delivering a message (POST /messages), reporting a delivery
// status (POST /status) and downloading the files of a message
// (GET /files/{id}). It also says when to retry.
//
// It keeps no queue: every call is one attempt. The caller stores what is
// still to be sent and calls again at the time Retry gives.
package outbound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
)

// Sender sends to other servers. Resolver is required; Client defaults to
// Resolver.Client, or amx.NewHTTPClient(nil).
type Sender struct {
	Resolver *discovery.Resolver
	Client   *http.Client
}

func (s *Sender) client() *http.Client {
	switch {
	case s.Client != nil:
		return s.Client
	case s.Resolver != nil && s.Resolver.Client != nil:
		return s.Resolver.Client
	}
	s.Client = amx.NewHTTPClient(nil)
	return s.Client
}

// Delivery is the outcome of sending a message to one recipient server.
type Delivery struct {
	// Host is the recipient server, or the recipient's domain when its
	// server could not be found.
	Host string
	// Recipients are the recipients of the message served by Host.
	Recipients []string
	// Results holds one result per recipient when the server took the
	// request. A recipient the server gave no result for is rejected
	// with UNKNOWN_RECIPIENT.
	Results []amx.Result
	// Err is set when the whole request failed. Temporary errors
	// (Err.Reason.Temporary()) are retried; Err.RetryAfter is the
	// server's Retry-After.
	Err *amx.Error
}

// Temporary reports whether the request is to be retried.
func (d Delivery) Temporary() bool { return d.Err != nil && d.Err.Reason.Temporary() }

// Deliver sends a signed message to the servers of the given recipients
// (all of m.To when none are given), one request per server, with the
// whole message and to unchanged (spec: Delivery, Sending). Recipients of
// different domains with the same server go in one request.
func (s *Sender) Deliver(ctx context.Context, m *amx.Message, recipients ...string) []Delivery {
	if len(recipients) == 0 {
		recipients = m.To
	}
	body, err := m.Bytes()
	if err != nil {
		return []Delivery{{Recipients: recipients, Err: amx.Errorf(amx.ReasonSchemaInvalid, "%v", err)}}
	}

	// Group the recipients by server.
	var out []Delivery
	groups := map[string]*Delivery{}
	var order []string
	for _, to := range recipients {
		domain := amx.DomainOf(to)
		host, err := s.Resolver.Host(ctx, domain, "")
		if err != nil {
			out = append(out, Delivery{Host: domain, Recipients: []string{to}, Err: discoveryError(err)})
			continue
		}
		g, ok := groups[host]
		if !ok {
			g = &Delivery{Host: host}
			groups[host] = g
			order = append(order, host)
		}
		g.Recipients = append(g.Recipients, to)
	}
	for _, host := range order {
		d := groups[host]
		d.Results, d.Err = s.deliver(ctx, body, m.V, d.Recipients)
		out = append(out, *d)
	}
	return out
}

func (s *Sender) deliver(ctx context.Context, body []byte, version string, recipients []string) ([]amx.Result, *amx.Error) {
	srv, err := s.Resolver.Server(ctx, amx.DomainOf(recipients[0]), "")
	if err != nil {
		return nil, discoveryError(err)
	}
	if !slices.Contains(srv.Doc.AMX, version) {
		return nil, amx.Errorf(amx.ReasonVersionNotSupported, "%s does not understand version %s", srv.Host, version)
	}
	if int64(len(body)) > srv.Doc.Limits.MessageBytes {
		return nil, amx.Errorf(amx.ReasonTooLarge, "message is %d bytes, %s takes %d", len(body), srv.Host, srv.Doc.Limits.MessageBytes)
	}
	resp, e := s.post(ctx, discovery.APIURL(srv.Doc.API, "messages", ""), body)
	if e != nil {
		return nil, e
	}
	res, err := amx.ParseDeliveryResults(resp)
	if err != nil {
		return nil, amx.Temporary(time.Minute, "%s answered with broken results: %v", srv.Host, err)
	}
	var results []amx.Result
	for _, to := range recipients {
		i := slices.IndexFunc(res.Results, func(r amx.Result) bool { return amx.SameAddress(r.To, to) })
		if i < 0 {
			results = append(results, amx.Rejected(to, amx.Errorf(amx.ReasonUnknownRecipient, "%s gave no result for %s", srv.Host, to)))
			continue
		}
		results = append(results, res.Results[i])
	}
	return results, nil
}

// SendStatus reports a delivery status to the server that signed the
// reported message: POST /status (spec: Status reports). selector is the
// one its server signature names (amx.Message.ServerSelector): "" for the
// server of senderDomain, otherwise the sending server of
// <selector>._amx.<senderDomain>. The report must be signed.
func (s *Sender) SendStatus(ctx context.Context, r *amx.StatusReport, senderDomain, selector string) *amx.Error {
	body, err := r.Bytes()
	if err != nil {
		return amx.Errorf(amx.ReasonSchemaInvalid, "%v", err)
	}
	srv, err := s.Resolver.Server(ctx, senderDomain, selector)
	if err != nil {
		return discoveryError(err)
	}
	_, e := s.post(ctx, discovery.APIURL(srv.Doc.API, "status", ""), body)
	return e
}

// post sends a JSON body and returns the body of a 2xx answer, or the
// error of the answer.
func (s *Sender) post(ctx context.Context, u string, body []byte) ([]byte, *amx.Error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, amx.Errorf(amx.ReasonSchemaInvalid, "%v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, amx.Temporary(0, "POST %s: %v", u, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, amx.Temporary(0, "POST %s: %v", u, err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return data, nil
	}
	return nil, answerError(resp, data, u)
}

// answerError turns a non-2xx answer into an *amx.Error.
func answerError(resp *http.Response, body []byte, u string) *amx.Error {
	code := resp.StatusCode
	retry := RetryAfter(resp.Header, time.Now())
	var e *amx.Error
	if b, err := amx.ParseErrorBody(body); err == nil {
		e = b.Error.AsError()
	}
	if e == nil || e.Reason == "" {
		e = &amx.Error{Message: fmt.Sprintf("%s %s", u, resp.Status)}
	}
	switch {
	case code == http.StatusTooManyRequests:
		e.Reason = amx.ReasonRateLimited
	case code >= 500:
		// Any 5xx is retried, whatever its body says.
		e.Reason = amx.ReasonTemporaryFailure
	case e.Reason == "" || e.Reason.Temporary():
		// A 4xx without an AMX reason is final.
		e.Reason = reasonForStatus(code)
	}
	e.RetryAfter = retry
	return e
}

func reasonForStatus(code int) amx.Reason {
	switch code {
	case http.StatusUnauthorized:
		return amx.ReasonSignatureInvalid
	case http.StatusForbidden:
		return amx.ReasonPolicyRejected
	case http.StatusNotFound:
		return amx.ReasonUnknownRecipient
	case http.StatusRequestEntityTooLarge:
		return amx.ReasonTooLarge
	}
	return amx.ReasonSchemaInvalid
}

// discoveryError turns a discovery failure into an *amx.Error: temporary
// failures are TEMPORARY_FAILURE, the others UNKNOWN_RECIPIENT (the
// domain has no working AMX server).
func discoveryError(err error) *amx.Error {
	if e, ok := err.(*amx.Error); ok {
		return e
	}
	if discovery.IsTemporary(err) {
		return amx.Temporary(0, "%v", err)
	}
	return amx.Errorf(amx.ReasonUnknownRecipient, "%v", err)
}

// RetryAfter reads a Retry-After header: seconds or an HTTP date
// (RFC 9110). It returns 0 when there is none.
func RetryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// Pauses between attempts (spec: Delivery, Retries): 1, 2, 4, 8, 16 and 32
// minutes, then every 60 minutes.
var pauses = []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute,
	16 * time.Minute, 32 * time.Minute, time.Hour}

// Retry returns when to make the next attempt after attempts failed
// attempts (1 after the first), the first of them at first. The pause is
// shifted at random by up to ±20 % and is at least retryAfter (the
// server's Retry-After). ok is false when the sender gives up: the next
// attempt would be more than 3 days after the first.
func Retry(first, now time.Time, attempts int, retryAfter time.Duration) (next time.Time, ok bool) {
	p := pauses[min(max(attempts, 1), len(pauses))-1]
	p = time.Duration(float64(p) * (0.8 + 0.4*rand.Float64()))
	p = max(p, retryAfter)
	next = now.Add(p)
	if next.Sub(first) > amx.GiveUpAfter {
		return time.Time{}, false
	}
	return next, true
}

// FetchFile downloads the file of a url part of m into w and checks its
// size and SHA-256 (spec: Files). The URL must be HTTPS on the server that
// signed m (the server of the sender's domain, or the sending server its
// selector names), so a message cannot make the recipient server fetch
// other addresses. maxBytes is this server's file limit.
//
// w receives the bytes before they are checked: on error, discard what it
// got. Errors are *amx.Error: FILE_NOT_AVAILABLE, TOO_LARGE and
// FILE_HASH_MISMATCH are final (content_expired with that reason), other
// reasons are temporary.
func (s *Sender) FetchFile(ctx context.Context, m *amx.Message, p amx.Part, maxBytes int64, w io.Writer) *amx.Error {
	if p.Kind != amx.PartURL || p.Info == nil || p.Info.Size == nil {
		return amx.Errorf(amx.ReasonSchemaInvalid, "not a url part with sha256 and size")
	}
	size := *p.Info.Size
	if size > maxBytes {
		return amx.Errorf(amx.ReasonTooLarge, "file is %d bytes, the limit is %d", size, maxBytes)
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" {
		return amx.Errorf(amx.ReasonFileNotAvailable, "file URL is not HTTPS")
	}
	host, err := s.Resolver.Host(ctx, amx.DomainOf(m.From), m.ServerSelector())
	if err != nil {
		return discoveryError(err)
	}
	if !strings.EqualFold(u.Hostname(), host) {
		return amx.Errorf(amx.ReasonFileNotAvailable, "file is not on the sender server %s", host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return amx.Errorf(amx.ReasonFileNotAvailable, "%v", err)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return amx.Temporary(0, "GET %s: %v", p.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		e := answerError(resp, body, p.URL)
		if !e.Reason.Temporary() {
			e.Reason = amx.ReasonFileNotAvailable
		}
		return e
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, size+1))
	if err != nil {
		return amx.Temporary(0, "GET %s: %v", p.URL, err)
	}
	return checkFile(h, n, size, p.Info.SHA256)
}

func checkFile(h hash.Hash, n, size int64, sum string) *amx.Error {
	if n != size {
		return amx.Errorf(amx.ReasonFileHashMismatch, "file is not %d bytes", size)
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return amx.Errorf(amx.ReasonFileHashMismatch, "file does not match its sha256")
	}
	return nil
}
