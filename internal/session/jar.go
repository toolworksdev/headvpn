// Package session persists separate app and IdP cookie jars.
// Guards: profile binding is checked on load; files are private and regular;
// writes are atomic; advisory locks serialize login across processes.
package session

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Cookie records a cookie and the URL that set it.
type Cookie struct {
	URL   string
	Value http.Cookie
}

// Jar records attributes that cookiejar deliberately omits from Cookies.
type Jar struct {
	mu       sync.Mutex
	jar      *cookiejar.Jar
	entries  map[string]Cookie
	now      func() time.Time
	revision uint64
}

// NewJar restores saved cookies with their original scope.
func NewJar(now func() time.Time, saved []Cookie) *Jar {
	if now == nil {
		now = time.Now
	}
	j, _ := cookiejar.New(nil)
	r := &Jar{jar: j, entries: make(map[string]Cookie), now: now}
	for _, e := range saved {
		if u, err := url.Parse(e.URL); err == nil {
			c := e.Value
			r.SetCookies(u, []*http.Cookie{&c})
		}
	}
	return r
}

// Cookies returns cookies applicable to u.
func (j *Jar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	// cookiejar uses the system clock; honour the injected clock as well.
	for key, entry := range j.entries {
		if !entry.Value.Expires.IsZero() && !entry.Value.Expires.After(j.now()) {
			origin, err := url.Parse(entry.URL)
			if err == nil {
				c := entry.Value
				c.MaxAge = -1
				j.jar.SetCookies(origin, []*http.Cookie{&c})
			}
			delete(j.entries, key)
			j.revision++
		}
	}
	return j.jar.Cookies(u)
}

// SetCookies records cookies received from u.
func (j *Jar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.jar.SetCookies(u, cookies)
	for _, p := range cookies {
		if p.Name == "aws-waf-token" {
			continue
		}
		c := *p
		domain := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		host := strings.ToLower(u.Hostname())
		if domain == "" {
			domain = host
		} else if host != domain && !strings.HasSuffix(host, "."+domain) {
			continue
		}
		if c.Path == "" || c.Path[0] != '/' {
			c.Path = "/"
			if i := strings.LastIndex(u.Path, "/"); i > 0 {
				c.Path = u.Path[:i]
			}
		}
		key := domain + "\n" + c.Path + "\n" + c.Name
		if c.MaxAge < 0 || (!c.Expires.IsZero() && !c.Expires.After(j.now()) && c.MaxAge == 0) {
			c.MaxAge = -1
			j.jar.SetCookies(u, []*http.Cookie{&c})
			delete(j.entries, key)
			j.revision++
			continue
		}
		if c.MaxAge > 0 {
			c.Expires = j.now().Add(time.Duration(c.MaxAge) * time.Second)
			c.MaxAge = 0
		}
		origin := *u
		origin.RawQuery, origin.Fragment, origin.RawFragment = "", "", ""
		origin.User = nil
		origin.ForceQuery = false
		j.entries[key] = Cookie{URL: origin.String(), Value: c}
		j.revision++
	}
}

// Snapshot returns the unexpired cookies for persistence.
func (j *Jar) Snapshot() []Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []Cookie
	for _, c := range j.entries {
		if c.Value.Expires.IsZero() || c.Value.Expires.After(j.now()) {
			out = append(out, c)
		}
	}
	return out
}

// Revision reports cookie jar changes.
func (j *Jar) Revision() uint64 { j.mu.Lock(); defer j.mu.Unlock(); return j.revision }
