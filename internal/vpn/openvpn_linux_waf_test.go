//go:build linux

package vpn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/toolworksdev/headvpn/internal/config"
	"github.com/toolworksdev/headvpn/internal/wafchallenge"
)

type fakeSolver struct{ calls int }

func (f *fakeSolver) Solve(ctx context.Context, page *url.URL) (wafchallenge.Token, error) {
	f.calls++
	return wafchallenge.Token{Value: "t", Expires: time.Now().Add(time.Hour)}, nil
}

// The Linux supervisor must hand the WAF challenge solver to the Keycloak login,
// like the macOS backend: without it a challenged IdP fails before the form.
func TestLinuxLoginSolvesWAFChallenge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-amzn-waf-action", "challenge")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	solver := &fakeSolver{}
	prev := linuxWAF
	linuxWAF = func() (wafchallenge.Solver, *wafchallenge.Cache) {
		return solver, &wafchallenge.Cache{Dir: t.TempDir()}
	}
	defer func() { linuxWAF = prev }()

	login, err := loginFunc(config.Profile{IdPOrigin: srv.URL, Username: "u"}, secrets{Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL + "/realms/r/protocol/saml?SAMLRequest=x")
	_, _ = login(context.Background(), u) // the fake IdP keeps challenging; only the solver call matters
	if solver.calls == 0 {
		t.Fatal("the Linux login never asked the WAF solver to answer the challenge")
	}
}
