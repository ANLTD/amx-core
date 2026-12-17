package discovery

import (
	"net/http"
	"testing"
	"time"
)

func TestParseRecords(t *testing.T) {
	tests := []struct {
		records []string
		want    string
	}{
		{[]string{"v=amx1; server=hub.example.com"}, "hub.example.com"},
		{[]string{"v=amx1;server=Hub.Example.com."}, "hub.example.com"},
		{[]string{"  v=amx1 ;  server = hub.example.com ; x=1"}, "hub.example.com"},
		{[]string{"v=spf1 -all", "v=amx1; server=hub.example.com"}, "hub.example.com"},
		{[]string{"v=amx1; server=a.example", "v=amx1; server=b.example"}, ""},
		{[]string{"v=amx10; server=hub.example.com"}, ""},
		{[]string{"server=hub.example.com; v=amx1"}, ""},
		{[]string{"v=amx1"}, ""},
		{[]string{"v=amx1; server=localhost"}, ""},
		{nil, ""},
	}
	for _, tt := range tests {
		if got := ParseRecords(tt.records); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.records, got, tt.want)
		}
	}
}

func TestFreshness(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	h := func(kv ...string) http.Header {
		x := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			x.Add(kv[i], kv[i+1])
		}
		return x
	}
	tests := []struct {
		h    http.Header
		want time.Duration
	}{
		{h(), time.Hour},
		{h("Cache-Control", "max-age=600"), 10 * time.Minute},
		{h("Cache-Control", "public, max-age=600", "Age", "100"), 500 * time.Second},
		{h("Cache-Control", "no-store"), 0},
		{h("Cache-Control", "no-cache, max-age=600"), 0},
		{h("Expires", now.Add(time.Hour).Format(http.TimeFormat), "Date", now.Format(http.TimeFormat)), time.Hour},
		{h("Expires", "0"), 0},
	}
	for _, tt := range tests {
		if got := Freshness(tt.h, now, time.Hour); got != tt.want {
			t.Errorf("%v: got %v, want %v", tt.h, got, tt.want)
		}
	}
}

func TestAPIURL(t *testing.T) {
	if got := APIURL("https://hub.example/amx/", "inboxes", "bot@@other.dev"); got != "https://hub.example/amx/inboxes/bot%40%40other.dev" {
		t.Error(got)
	}
	if got := APIURL("https://hub.example/amx", "inboxes", "a/b+c?d#e%f@@x.dev"); got != "https://hub.example/amx/inboxes/a%2Fb%2Bc%3Fd%23e%25f%40%40x.dev" {
		t.Error(got)
	}
	if got := APIURL("https://hub.example/amx", "messages", ""); got != "https://hub.example/amx/messages" {
		t.Error(got)
	}
}
