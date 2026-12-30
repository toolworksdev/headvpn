package vpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/toolworksdev/headvpn/internal/idp/keycloak"
	"github.com/toolworksdev/headvpn/internal/kibana"
	"github.com/toolworksdev/headvpn/internal/secret"
	"github.com/toolworksdev/headvpn/internal/wafchallenge"
)

func TestSilentProtocolFailuresNeverBurnCode(t *testing.T) {
	for _, mode := range []string{"challenge", "origin", "login-5xx"} {
		t.Run(mode, func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			goodSession(t, f, d)
			f.expired.Store(true)
			switch mode {
			case "login-5xx":
				f.loginStatus.Store(http.StatusBadGateway)
			case "challenge":
				f.challenge.Store(true)
			case "origin":
				f.wrongAction.Store(true)
			}
			_, body, err := runSession(t, f, d, KibanaOptions{})
			if mode == "challenge" && !errors.Is(err, wafchallenge.ErrUnsolved) {
				t.Fatalf("lost WAF cause: %v", err)
			}
			if mode == "origin" && (err == nil || !strings.Contains(err.Error(), "refusing")) {
				t.Fatalf("lost origin refusal: %v", err)
			}
			if err == nil || len(body) != 0 || f.password.Load() != 1 || f.otp.Load() != 1 {
				t.Fatal("silent protocol failure retried credentials")
			}
		})
	}
}

func TestSilentAssertionRefusedRenewsOnce(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(fmt.Sprint(persistent), func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			goodSession(t, f, d)
			f.expired.Store(true)
			f.acsStatus.Store(http.StatusForbidden)
			// Clear only after the refused ACS response, so full login can succeed.
			if !persistent {
				d.AppTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
					resp, err := f.app.Client().Transport.RoundTrip(req)
					if req.URL.Path == "/acs" {
						f.acsStatus.Store(0)
					}
					return resp, err
				})
			}
			_, _, err := runSession(t, f, d, KibanaOptions{})
			if persistent && !errors.Is(err, kibana.ErrAssertionRefused) || !persistent && err != nil {
				t.Fatalf("error: %v", err)
			}
			if f.password.Load() != 2 || f.otp.Load() != 2 || f.silent.Load() != 1 {
				t.Fatal("assertion refusal did not cause exactly one full login")
			}
		})
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRejectedNewLoginPreservesSession(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	goodSession(t, f, d)
	before, err := os.ReadFile(d.Sessions.Path("search"))
	if err != nil {
		t.Fatal(err)
	}
	f.reject.Store(true)
	_, _, err = runSession(t, f, d, KibanaOptions{NewLogin: true})
	if !errors.Is(err, keycloak.ErrRejected) {
		t.Fatalf("error: %v", err)
	}
	after, err := os.ReadFile(d.Sessions.Path("search"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejection changed stored session")
	}
	goodSession(t, f, d)
}

func TestRejectionWhileQueryInFlight(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	goodSession(t, f, d)
	f.expired.Store(true)
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	slow := d
	slow.AppTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/api/console/proxy" {
			once.Do(func() { close(entered) })
			<-resume
		}
		return d.AppTransport.RoundTrip(req)
	})
	done := make(chan error, 1)
	go func() { _, _, err := runSession(t, f, slow, KibanaOptions{}); done <- err }()
	<-entered
	f.reject.Store(true)
	_, _, err := runSession(t, f, d, KibanaOptions{NewLogin: true})
	close(resume)
	if !Rejected(err) {
		t.Fatalf("forced login: %v", err)
	}
	err = <-done
	if !errors.Is(err, keycloak.ErrRejected) || !strings.Contains(err.Error(), "concurrent login was rejected") {
		t.Fatalf("waiter: %v", err)
	}
	if f.password.Load() != 2 || f.otp.Load() != 1 {
		t.Fatal("waiter sent credentials")
	}
}

func TestUnavailableSessionStorage(t *testing.T) {
	for _, mode := range []string{"no-home", "directory", "lock"} {
		t.Run(mode, func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			switch mode {
			case "no-home":
				d.Sessions.Dir = ""
			case "directory":
				p := filepath.Join(d.Sessions.Dir, "file")
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				d.Sessions.Dir = p
			case "lock":
				if err := os.Mkdir(d.Sessions.Path("search")+".lock", 0o700); err != nil {
					t.Fatal(err)
				}
			}
			warnings := 0
			status, body, err := runSession(t, f, d, KibanaOptions{Warn: func(string) { warnings++ }})
			if err != nil || status != http.StatusOK || string(body) != "answer" || warnings != 1 {
				t.Fatalf("status=%d warnings=%d error=%v", status, warnings, err)
			}
			_, _, err = runSession(t, f, d, KibanaOptions{ForgetSession: true})
			if err == nil {
				t.Fatal("forget succeeded without storage")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_, _, err = KibanaQuery(ctx, "search", f.config(), "_cat", nil, d, KibanaOptions{})
			if !errors.Is(err, context.Canceled) || f.password.Load() != 1 {
				t.Fatal("cancellation fell through")
			}
		})
	}
}

func TestOTPResolvedAtOTPPage(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	secret.SetTestHooks(d.Secrets, func(name string) string {
		if name == "OTP" && f.password.Load() != 1 {
			t.Error("OTP resolved before OTP page")
		}
		return "secret-private"
	})
	goodSession(t, f, d)
}
