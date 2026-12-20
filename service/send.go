package service

import (
	"encoding/json"
	"strings"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/outbound"
)

// The logic of the send and status requests, apart from HTTP.

// attempt says which attempt of a send this is.
type attempt struct {
	// Attempt is 1 for the first attempt, 2 for the first retry, ...
	Attempt int `json:"attempt"`
	// FirstAttemptAt is when the first attempt was made. Default: now.
	FirstAttemptAt *time.Time `json:"firstAttemptAt"`
}

// normalize returns the attempt number (at least 1) and the time of the
// first attempt (now for the first one).
func (a attempt) normalize(now time.Time) (int, time.Time) {
	n, first := max(a.Attempt, 1), now
	if a.FirstAttemptAt != nil && !a.FirstAttemptAt.IsZero() {
		first = *a.FirstAttemptAt
	}
	return n, first
}

// prepareMessage reads the message of a send request and makes it ready
// to send. A message without a server signature gets the missing v,
// messageId and createdAt and is signed by this service: as the server of
// its domain, or with selector as a sending server. A message with a
// server signature (a retry) is sent as it is. The result is checked as
// the recipient will check it; its Raw is what is sent.
func (s *Service) prepareMessage(raw []byte, selector string, now time.Time) (*amx.Message, error) {
	m, err := amx.DecodeMessage(raw)
	if err != nil {
		return nil, amx.Errorf(amx.ReasonSchemaInvalid, "message: %v", err)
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
		if selector != "" {
			err = m.SignAsSendingServer(selector, s.cfg.Key)
		} else {
			err = m.Sign(amx.ByServer, s.cfg.Key)
		}
		if err != nil {
			return nil, err
		}
	}
	b, err := m.Bytes()
	if err != nil {
		return nil, err
	}
	return amx.ParseMessage(b)
}

func hasServerSignature(m *amx.Message) bool {
	for _, sig := range m.Sig {
		if sig.By == amx.ByServer {
			return true
		}
	}
	return false
}

// sendAnswerFor turns the deliveries of one attempt into the answer: a
// result per recipient and, when some are pending, the time of the next
// attempt. After amx.GiveUpAfter the pending recipients are rejected.
func sendAnswerFor(message []byte, deliveries []outbound.Delivery, a attempt, now time.Time) sendAnswer {
	n, first := a.normalize(now)
	ans := sendAnswer{Message: message, Recipients: []recipientResult{}, Attempt: n}
	var retryAfter time.Duration
	var pending []int
	for _, d := range deliveries {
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
	if len(pending) == 0 {
		return ans
	}
	if next, ok := outbound.Retry(first, now, n, retryAfter); ok {
		ans.RetryAt = &next
		return ans
	}
	for _, i := range pending {
		ans.Recipients[i].Status = "rejected"
		ans.Recipients[i].Error.Message = "gave up after 3 days: " + ans.Recipients[i].Error.Message
	}
	return ans
}

// prepareReport reads the status report of a status request and makes it
// ready to send: missing v and at are filled in and an unsigned report is
// signed by this service. The result is checked as the other server will
// check it; its Raw is what is sent.
func (s *Service) prepareReport(raw []byte, now time.Time) (*amx.StatusReport, error) {
	var f struct {
		V         string          `json:"v"`
		MessageID string          `json:"messageId"`
		Recipient string          `json:"recipient"`
		Status    string          `json:"status"`
		At        *time.Time      `json:"at"`
		Reason    string          `json:"reason"`
		Sig       []amx.Signature `json:"sig"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, amx.Errorf(amx.ReasonSchemaInvalid, "report: %v", err)
	}
	rep := &amx.StatusReport{V: f.V, MessageID: f.MessageID, Recipient: f.Recipient,
		Status: amx.DeliveryStatus(f.Status), Reason: amx.Reason(f.Reason), Sig: f.Sig, At: now}
	if f.At != nil {
		rep.At = *f.At
	}
	if rep.V == "" {
		rep.V = amx.Version
	}
	if len(rep.Sig) == 0 {
		if err := rep.Sign(s.cfg.Key); err != nil {
			return nil, err
		}
	}
	b, err := rep.Bytes()
	if err != nil {
		return nil, err
	}
	return amx.ParseStatusReport(b)
}

// reportDomain returns the domain a status report goes to: the domain of
// sender (the from address of the reported message, or a domain). The
// selector, if any, is checked too.
func reportDomain(sender, selector string) (string, error) {
	domain := sender
	if strings.Contains(domain, "@@") {
		domain = amx.DomainOf(domain)
	}
	if amx.CheckDomain(domain) != nil {
		return "", amx.Errorf(amx.ReasonSchemaInvalid, "sender: not an address or domain")
	}
	if selector != "" {
		if err := amx.CheckSelector(selector); err != nil {
			return "", err
		}
	}
	return domain, nil
}

// statusAnswerFor turns the outcome of sending a report into the answer:
// sent, rejected, or pending with the time of the next attempt.
func statusAnswerFor(report []byte, e *amx.Error, a attempt, now time.Time) statusSendAnswer {
	n, first := a.normalize(now)
	ans := statusSendAnswer{Report: report, Status: "sent", Attempt: n}
	if e == nil {
		return ans
	}
	ans.Status, ans.Error = "rejected", toAPIError(e)
	if e.Reason.Temporary() {
		if next, ok := outbound.Retry(first, now, n, e.RetryAfter); ok {
			ans.Status, ans.RetryAt = "pending", &next
		}
	}
	return ans
}
