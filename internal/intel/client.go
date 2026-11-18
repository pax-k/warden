package intel

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// maxRedirects bounds how many redirects one download follows.
const maxRedirects = 5

// safeHeaders are the only headers kept when a redirect moves to another
// host. Go strips Authorization and cookies itself, but not custom headers
// such as ThreatFox's Auth-Key or AbuseIPDB's Key, which would otherwise be
// handed to whatever host the feed redirects to.
var safeHeaders = map[string]bool{"User-Agent": true, "Accept": true, "Accept-Encoding": true, "Content-Type": true}

// HTTPClient is the client every feed, list and database download uses.
// Redirects may not downgrade https to http, may not hop more than
// maxRedirects times, and lose every header but safeHeaders when they move
// to another host.
func HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: checkRedirect}
}

// PlainHTTP reports whether a list is fetched over http to another host:
// anyone on the path could rewrite it, so it never carries a key and is
// never promoted to a feed set.
func PlainHTTP(raw string) bool {
	return strings.HasPrefix(raw, "http://") && !loopbackURL(raw)
}

// loopbackURL reports whether raw points at this host (a local mirror or a
// test server), where plain http has no network path to tamper with.
func loopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.IsLoopback()
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("too many redirects")
	}
	first := via[0]
	if first.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("redirect from https to " + req.URL.Scheme + " refused")
	}
	if req.URL.Host != first.URL.Host {
		for k := range req.Header {
			if !safeHeaders[http.CanonicalHeaderKey(k)] {
				req.Header.Del(k)
			}
		}
	}
	return nil
}
