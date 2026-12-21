package web

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Request budgets for the anonymous endpoints, per client address. A whole meeting
// may vote at once from one address behind a campus network's address translation,
// so the budgets allow for hundreds of voters a minute: they stop floods, not
// voters. A page view fetches the key once and looks up the ballot once.
//
// Ballots have no such budget, since one sender could use it up for everyone at the
// same address. Forged ballots cost little to refuse, and package ballot limits how
// often each genuine one may change.
const (
	keyRequestsPerMinute = 1200
	// A lookup takes two requests: the challenge and the lookup itself.
	lookupRequestsPerMinute = 1200
)

// textTooManyRequests explains a refusal by the rate limit.
const textTooManyRequests = "too many requests from your network; please wait a minute and try again"

// rateLimiter gives each client address a budget of requests that refills
// steadily, up to a full minute's worth.
//
// The anonymous endpoints must not record who calls them, so the addresses are
// held only in memory, never logged or stored, and each is forgotten once its
// budget has refilled, which takes at most a minute after its last request.
type rateLimiter struct {
	perMinute float64
	// now returns the current time; tests replace it.
	now func() time.Time

	mutex   sync.Mutex
	buckets map[netip.Prefix]bucket
	// lastPrune is when forgotten addresses were last removed.
	lastPrune time.Time
}

// bucket is the remaining budget of one address.
type bucket struct {
	tokens  float64
	updated time.Time
}

func newRateLimiter(perMinute int) *rateLimiter {
	return &rateLimiter{perMinute: float64(perMinute), now: time.Now, buckets: make(map[netip.Prefix]bucket)}
}

// allow reports whether the address may make another request now, and if so
// takes one from its budget.
func (limiter *rateLimiter) allow(address netip.Prefix) bool {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	now := limiter.now()
	limiter.pruneOnceAMinute(now)

	current, known := limiter.buckets[address]
	if !known {
		current = bucket{tokens: limiter.perMinute, updated: now}
	}
	current = limiter.refilled(current, now)
	if current.tokens < 1 {
		limiter.buckets[address] = current
		return false
	}
	current.tokens--
	limiter.buckets[address] = current
	return true
}

// refilled returns the bucket with the budget earned since it was last updated.
func (limiter *rateLimiter) refilled(old bucket, now time.Time) bucket {
	earned := now.Sub(old.updated).Minutes() * limiter.perMinute
	return bucket{tokens: min(limiter.perMinute, old.tokens+earned), updated: now}
}

// pruneOnceAMinute forgets addresses whose budget is full again, as they are
// indistinguishable from addresses never seen. Doing so at most once a minute
// keeps the cost per request low.
func (limiter *rateLimiter) pruneOnceAMinute(now time.Time) {
	if now.Sub(limiter.lastPrune) < time.Minute {
		return
	}
	limiter.lastPrune = now
	for address, old := range limiter.buckets {
		if limiter.refilled(old, now).tokens >= limiter.perMinute {
			delete(limiter.buckets, address)
		}
	}
}

// clientNetwork returns the address a request came from, as the unit that is
// limited. An IPv6 address is widened to its /64 network, since one machine
// usually controls all of it. The service is reached directly, not through a
// proxy, so the connection's address is the client's.
func clientNetwork(request *http.Request) netip.Prefix {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		host = request.RemoteAddr
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		// Not expected from a real connection; such requests share one budget.
		return netip.Prefix{}
	}
	address = address.Unmap()
	if address.Is6() {
		network, _ := address.Prefix(64)
		return network
	}
	return netip.PrefixFrom(address, 32)
}

// rateLimited refuses requests beyond the limiter's budget for their address.
func (site *site) rateLimited(limiter *rateLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		if !limiter.allow(clientNetwork(request)) {
			response.Header().Set("Retry-After", "60")
			site.sendJSON(response, http.StatusTooManyRequests, errorResponse{Error: textTooManyRequests})
			return
		}
		next(response, request)
	}
}
