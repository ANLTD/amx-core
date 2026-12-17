package outbound

import (
	"net/http"
	"testing"
	"time"

	amx "github.com/ANLTD/amx-core"
)

func TestRetry(t *testing.T) {
	first := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		for range 50 {
			next, ok := Retry(first, first, i+1, 0)
			p := next.Sub(first)
			lo, hi := time.Duration(float64(w*time.Minute)*0.8), time.Duration(float64(w*time.Minute)*1.2)
			if !ok || p < lo || p > hi {
				t.Fatalf("attempt %d: pause %v, want %v ±20%%", i+1, p, w*time.Minute)
			}
		}
	}
	// Retry-After is a minimum.
	if next, _ := Retry(first, first, 1, 10*time.Minute); next.Sub(first) != 10*time.Minute {
		t.Errorf("Retry-After: %v", next.Sub(first))
	}
	// Give up after 3 days.
	if _, ok := Retry(first, first.Add(amx.GiveUpAfter-10*time.Minute), 40, 0); ok {
		t.Error("retry after 3 days")
	}
	if _, ok := Retry(first, first.Add(amx.GiveUpAfter-2*time.Hour), 40, 0); !ok {
		t.Error("gave up before 3 days")
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":     0,
		"120":  2 * time.Minute,
		"-5":   0,
		"soon": 0,
		now.Add(time.Hour).Format(http.TimeFormat):  time.Hour,
		now.Add(-time.Hour).Format(http.TimeFormat): 0,
	} {
		h := http.Header{}
		if v != "" {
			h.Set("Retry-After", v)
		}
		if got := RetryAfter(h, now); got != want {
			t.Errorf("%q: got %v, want %v", v, got, want)
		}
	}
}
