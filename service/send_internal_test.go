package service

import (
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/outbound"
)

func TestSendAnswerFor(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	deliveries := []outbound.Delivery{
		{Host: "mx.hub.example", Recipients: []string{"a@@hub.example", "b@@hub.example"}, Results: []amx.Result{
			amx.Accepted("a@@hub.example"),
			amx.Rejected("b@@hub.example", amx.Errorf(amx.ReasonUnknownRecipient, "no such mailbox")),
		}},
		{Host: "other.dev", Recipients: []string{"bot@@other.dev"}, Err: amx.Temporary(90*time.Second, "busy")},
		{Host: "gone.example", Recipients: []string{"x@@gone.example"}, Err: amx.Errorf(amx.ReasonUnknownRecipient, "no AMX server")},
	}

	ans := sendAnswerFor([]byte(`{}`), deliveries, attempt{}, now)
	got := map[string]string{}
	for _, r := range ans.Recipients {
		got[r.To] = r.Status
	}
	want := map[string]string{"a@@hub.example": "accepted", "b@@hub.example": "rejected", "bot@@other.dev": "pending", "x@@gone.example": "rejected"}
	for to, st := range want {
		if got[to] != st {
			t.Errorf("%s: %s, want %s", to, got[to], st)
		}
	}
	if ans.Attempt != 1 || ans.RetryAt == nil || ans.RetryAt.Sub(now) < 90*time.Second {
		t.Errorf("attempt %d, retry at %v", ans.Attempt, ans.RetryAt)
	}

	// After three days the pending recipient is given up.
	first := now.Add(-amx.GiveUpAfter)
	ans = sendAnswerFor([]byte(`{}`), deliveries[1:2], attempt{Attempt: 20, FirstAttemptAt: &first}, now)
	if ans.RetryAt != nil || ans.Recipients[0].Status != "rejected" {
		t.Errorf("give up: %+v", ans.Recipients[0])
	}
}

func TestStatusAnswerFor(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if a := statusAnswerFor(nil, nil, attempt{}, now); a.Status != "sent" {
		t.Errorf("sent: %s", a.Status)
	}
	if a := statusAnswerFor(nil, amx.Temporary(time.Minute, "busy"), attempt{}, now); a.Status != "pending" || a.RetryAt == nil {
		t.Errorf("pending: %s", a.Status)
	}
	if a := statusAnswerFor(nil, amx.Errorf(amx.ReasonSignatureInvalid, "bad"), attempt{}, now); a.Status != "rejected" || a.RetryAt != nil {
		t.Errorf("rejected: %s", a.Status)
	}
}

func TestReportDomain(t *testing.T) {
	for _, c := range []struct{ sender, selector, want string }{
		{"planner@@hub.example", "", "hub.example"},
		{"hub.example", "mailer", "hub.example"},
		{"not a domain", "", ""},
		{"hub.example", "Mailer", ""},
	} {
		got, err := reportDomain(c.sender, c.selector)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("reportDomain(%q, %q) = %q, %v", c.sender, c.selector, got, err)
		}
	}
}
