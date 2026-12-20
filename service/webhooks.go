package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
	"github.com/ANLTD/amx-core/inbound"
	"github.com/ANLTD/amx-core/internal/jsonio"
	"github.com/ANLTD/amx-core/outbound"
)

// webhooks is the inbound.Provider of the service: it asks the provider
// over HTTP.
type webhooks struct {
	base   string
	token  string
	client *http.Client
}

// apiError is an error in the internal API and the webhooks:
// {"reason": "UNKNOWN_RECIPIENT", "message": "No such mailbox"}.
type apiError struct {
	Reason   amx.Reason        `json:"reason"`
	Message  string            `json:"message,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

func toAPIError(e *amx.Error) *apiError {
	if e == nil {
		return nil
	}
	return &apiError{Reason: e.Reason, Message: e.Message, Metadata: e.Metadata}
}

func (a *apiError) amx() *amx.Error {
	return &amx.Error{Reason: a.Reason, Message: a.Message, Metadata: a.Metadata}
}

type checkRequest struct {
	Message json.RawMessage `json:"message"`
}

type checkAnswer struct {
	Duplicate  bool `json:"duplicate"`
	Recipients []struct {
		To    string    `json:"to"`
		Error *apiError `json:"error"`
	} `json:"recipients"`
}

type storeRequest struct {
	Message    json.RawMessage `json:"message"`
	Recipients []string        `json:"recipients"`
	// Selector is the selector the server signature names, when a sending
	// server signed the message. Send it back with status reports.
	Selector string `json:"selector,omitempty"`
}

type statusRequest struct {
	Report json.RawMessage `json:"report"`
}

func (p *webhooks) Check(ctx context.Context, m *amx.Message) (*inbound.Check, error) {
	var a checkAnswer
	if err := p.call(ctx, http.MethodPost, "/check", checkRequest{Message: m.Raw()}, &a); err != nil {
		return nil, err
	}
	c := &inbound.Check{Duplicate: a.Duplicate}
	for _, r := range a.Recipients {
		rc := inbound.RecipientCheck{To: r.To}
		if r.Error != nil {
			if !r.Error.Reason.Known() {
				return nil, fmt.Errorf("check webhook: unknown reason %q for %s", r.Error.Reason, r.To)
			}
			rc.Error = r.Error.amx()
		}
		// Only recipients of this message count.
		for _, to := range m.To {
			if amx.SameAddress(to, r.To) {
				c.Recipients = append(c.Recipients, rc)
				break
			}
		}
	}
	return c, nil
}

func (p *webhooks) Store(ctx context.Context, m *amx.Message, recipients []string) error {
	return p.call(ctx, http.MethodPost, "/store", storeRequest{Message: m.Raw(), Recipients: recipients, Selector: m.ServerSelector()}, nil)
}

func (p *webhooks) Inbox(ctx context.Context, address string) (*amx.InboxInfo, error) {
	var raw json.RawMessage
	if err := p.call(ctx, http.MethodGet, "/inboxes/"+discovery.PathSegment(address), nil, &raw); err != nil {
		if e := asWebhookError(err); e != nil && e.status == http.StatusNotFound {
			return nil, amx.Errorf(amx.ReasonUnknownRecipient, "No such mailbox")
		}
		return nil, err
	}
	info, err := amx.ParseInboxInfo(raw)
	if err != nil {
		return nil, fmt.Errorf("inboxes webhook: %w", err)
	}
	if !amx.SameAddress(info.Address, address) {
		return nil, fmt.Errorf("inboxes webhook answered for %s", info.Address)
	}
	return info, nil
}

func (p *webhooks) File(ctx context.Context, id string) (*inbound.File, error) {
	req, err := p.request(ctx, http.MethodGet, "/files/"+discovery.PathSegment(id), nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("files webhook: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, amx.Errorf(amx.ReasonFileNotAvailable, "No such file")
		}
		return nil, readError(resp)
	}
	return &inbound.File{Body: resp.Body, Size: resp.ContentLength, MediaType: resp.Header.Get("Content-Type")}, nil
}

func (p *webhooks) Status(ctx context.Context, r *amx.StatusReport) error {
	return p.call(ctx, http.MethodPost, "/status", statusRequest{Report: r.Raw()}, nil)
}

func (p *webhooks) request(ctx context.Context, method, path string, body any) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		b, err := jsonio.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// call makes a webhook request and decodes a JSON answer into out.
func (p *webhooks) call(ctx context.Context, method, path string, body, out any) error {
	req, err := p.request(ctx, method, path, body)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s webhook: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return readError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return fmt.Errorf("%s webhook: %w", path, err)
	}
	return nil
}

// webhookError is a non-2xx webhook answer without an AMX reason.
type webhookError struct {
	status int
	text   string
}

func (e *webhookError) Error() string {
	return fmt.Sprintf("webhook answered %d: %s", e.status, e.text)
}

func asWebhookError(err error) *webhookError {
	e, _ := err.(*webhookError)
	return e
}

// readError reads a webhook error answer. An answer {"error": {"reason":
// ...}} with an AMX reason goes to the other server as it is; 429 is
// RATE_LIMITED; 503 with Retry-After is TEMPORARY_FAILURE with that
// Retry-After; anything else is a problem of this side (temporary).
func readError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var body struct {
		Error *apiError `json:"error"`
	}
	if json.Unmarshal(b, &body) == nil && body.Error != nil && body.Error.Reason.Known() {
		e := body.Error.amx()
		e.RetryAfter = outbound.RetryAfter(resp.Header, time.Now())
		return e
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		e := amx.Errorf(amx.ReasonRateLimited, "Too many requests")
		e.RetryAfter = outbound.RetryAfter(resp.Header, time.Now())
		return e
	case http.StatusServiceUnavailable:
		// The provider is busy: pass its Retry-After on, not its text.
		if ra := outbound.RetryAfter(resp.Header, time.Now()); ra > 0 {
			return amx.Temporary(ra, "Temporary failure, retry later")
		}
	}
	return &webhookError{status: resp.StatusCode, text: string(bytes.TrimSpace(b))}
}
