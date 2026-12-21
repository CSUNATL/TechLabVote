package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// limiterAt returns a limiter whose clock the test moves.
func limiterAt(perMinute int) (*rateLimiter, *time.Time) {
	clock := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	limiter := newRateLimiter(perMinute)
	limiter.now = func() time.Time { return clock }
	return limiter, &clock
}

func TestRateLimiterRefusesBeyondBudgetAndRefills(t *testing.T) {
	limiter, clock := limiterAt(3)
	first, second := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/32")
	for request := 1; request <= 3; request++ {
		if !limiter.allow(first) {
			t.Fatalf("request %d refused", request)
		}
	}
	if limiter.allow(first) {
		t.Error("fourth request within the minute allowed")
	}
	if !limiter.allow(second) {
		t.Error("another address shares the budget")
	}
	*clock = clock.Add(20 * time.Second) // Earns one request.
	if !limiter.allow(first) || limiter.allow(first) {
		t.Error("budget did not refill by one request in 20 seconds")
	}
}

func TestRateLimiterForgetsAddresses(t *testing.T) {
	limiter, clock := limiterAt(3)
	limiter.allow(netip.MustParsePrefix("192.0.2.1/32"))
	*clock = clock.Add(2 * time.Minute)
	limiter.allow(netip.MustParsePrefix("192.0.2.2/32"))
	if _, kept := limiter.buckets[netip.MustParsePrefix("192.0.2.1/32")]; kept || len(limiter.buckets) != 1 {
		t.Errorf("addresses held: %v", limiter.buckets)
	}
}

func TestClientNetwork(t *testing.T) {
	cases := map[string]string{
		"192.0.2.7:443":              "192.0.2.7/32",
		"[::ffff:192.0.2.7]:443":     "192.0.2.7/32",
		"[2001:db8:1:2:aaaa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:443":      "2001:db8:1:3::/64",
		"not an address":             "invalid Prefix",
	}
	for remote, expected := range cases {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = remote
		if got := clientNetwork(request).String(); got != expected {
			t.Errorf("%s: %s, expected %s", remote, got, expected)
		}
	}
}

func TestAnonymousEndpointsAreRateLimited(t *testing.T) {
	site := newTestSite(t)
	person := site.newBrowser(t)
	for request := 1; request <= keyRequestsPerMinute; request++ {
		if status := person.get("/anon/issues/9/key").status; status != http.StatusNotFound {
			t.Fatalf("request %d: status %d", request, status)
		}
	}
	refused := person.get("/anon/issues/9/key")
	if refused.status != http.StatusTooManyRequests || refused.header.Get("Retry-After") != "60" {
		t.Errorf("status %d, Retry-After %q", refused.status, refused.header.Get("Retry-After"))
	}
	expectContains(t, refused, textTooManyRequests)
	ballot, err := http.NewRequest(http.MethodPost, site.server.URL+"/anon/issues/9/ballot", strings.NewReader("{}"))
	must(t, err)
	if status := person.send(ballot).status; status == http.StatusTooManyRequests {
		t.Error("the ballot endpoint shares the key endpoint's budget")
	}
}
