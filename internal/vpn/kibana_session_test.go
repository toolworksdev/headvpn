package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/toolworksdev/headvpn/internal/config"
	"github.com/toolworksdev/headvpn/internal/kibana"
	"github.com/toolworksdev/headvpn/internal/secret"
	"github.com/toolworksdev/headvpn/internal/session"
)

type sessionFixture struct {
	loginStatus                                              atomic.Int32
	app, idp                                                 *httptest.Server
	password, otp, silent, acs, queries, idpHits, oldCookies atomic.Int32
	expired, ssoExpired, reject, alwaysExpired, rotate       atomic.Bool
	expiry, status, idpStatus                                atomic.Int32
	delay                                                    atomic.Int64
	challenge, wrongAction                                   atomic.Bool
	acsStatus                                                atomic.Int32
}

func newSessionFixture(t *testing.T) *sessionFixture {
	t.Helper()
	f := &sessionFixture{}
	f.expiry.Store(http.StatusUnauthorized)
	f.app = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/other") {
		case "/auth/saml/login":
			if status := f.loginStatus.Load(); status != 0 {
				w.WriteHeader(int(status))
				return
			}
			if len(r.Cookies()) > 0 {
				f.oldCookies.Add(1)
			}
			http.Redirect(w, r, f.idp.URL+"/login", http.StatusFound)
		case "/acs":
			if status := f.acsStatus.Load(); status != 0 {
				w.WriteHeader(int(status))
				return
			}
			f.acs.Add(1)
			f.expired.Store(false)
			http.SetCookie(w, &http.Cookie{Name: "app", Value: fmt.Sprintf("app-private-%d", f.acs.Load()), Path: "/", Secure: true})
			fmt.Fprint(w, "ok")
		case "/api/console/proxy":
			f.queries.Add(1)
			if st := f.status.Load(); st != 0 {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(int(st))
				fmt.Fprint(w, "<html>upstream error</html>")
				return
			}
			cookie, err := r.Cookie("app")
			valid := err == nil && (cookie.Value == fmt.Sprintf("app-private-%d", f.acs.Load()) || f.rotate.Load() && cookie.Value == "rotated-private")
			if !valid || f.expired.Load() || f.alwaysExpired.Load() {
				switch f.expiry.Load() {
				case http.StatusFound:
					http.Redirect(w, r, f.idp.URL+"/login", http.StatusFound)
				case http.StatusSeeOther:
					http.Redirect(w, r, "/login", http.StatusFound)
				case http.StatusOK:
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, "<html>login</html>")
				default:
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"expired"}`)
				}
				return
			}
			if f.rotate.Load() {
				http.SetCookie(w, &http.Cookie{Name: "app", Value: "rotated-private", Path: "/", Secure: true})
			}
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "answer")
		default:
			http.NotFound(w, r)
		}
	}))
	f.idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.idpHits.Add(1)
		if f.challenge.Load() {
			w.Header().Set("x-amzn-waf-action", "challenge")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if st := f.idpStatus.Load(); st != 0 {
			w.WriteHeader(int(st))
			return
		}
		saml := func() {
			target := f.app.URL
			if f.wrongAction.Load() {
				target = f.idp.URL
			}
			fmt.Fprintf(w, `<form action="%s/acs"><input name="SAMLResponse" value="assertion-private"></form>`, target)
		}
		switch r.URL.Path {
		case "/login":
			time.Sleep(time.Duration(f.delay.Load()))
			if _, err := r.Cookie("sso"); err == nil && !f.ssoExpired.Load() {
				f.silent.Add(1)
				saml()
				return
			}
			fmt.Fprint(w, `<form id="kc-form-login" action="/password"><input name="username"><input name="password"></form>`)
		case "/password":
			f.password.Add(1)
			if f.reject.Load() {
				fmt.Fprint(w, `<form id="kc-form-login"><input name="username"><input name="password"></form>`)
				return
			}
			fmt.Fprint(w, `<form action="/otp"><input name="otp"></form>`)
		case "/otp":
			f.otp.Add(1)
			f.ssoExpired.Store(false)
			http.SetCookie(w, &http.Cookie{Name: "sso", Value: "sso-private", Path: "/", Secure: true})
			saml()
		}
	}))
	t.Cleanup(f.idp.Close)
	t.Cleanup(f.app.Close)
	return f
}

func (f *sessionFixture) config() config.Kibana {
	return config.Kibana{IdP: "keycloak", URL: f.app.URL, IdPOrigin: f.idp.URL, Username: "reader", Password: "env:PASSWORD", OTP: "env:OTP"}
}

func (f *sessionFixture) deps(dir string) Deps {
	r := secret.NewResolver(nil)
	secret.SetTestHooks(r, func(string) string { return "secret-private" })
	return Deps{Secrets: r, Sessions: session.Store{Dir: dir}, HTTP: f.idp.Client(), AppTransport: f.app.Client().Transport, Now: time.Now}
}

func runSession(t *testing.T, f *sessionFixture, d Deps, o KibanaOptions) (int, []byte, error) {
	t.Helper()
	return KibanaQuery(context.Background(), "search", f.config(), "_cat/indices", nil, d, o)
}

func goodSession(t *testing.T, f *sessionFixture, d Deps) {
	t.Helper()
	st, b, err := runSession(t, f, d, KibanaOptions{})
	if err != nil || st != http.StatusOK || string(b) != "answer" {
		t.Fatalf("status=%d body=%q err=%v", st, b, err)
	}
}

func TestKibanaReuseAndRenew(t *testing.T) {
	for _, expiry := range []int32{http.StatusUnauthorized, http.StatusFound, http.StatusSeeOther, http.StatusOK} {
		t.Run(fmt.Sprint(expiry), func(t *testing.T) {
			f := newSessionFixture(t)
			dir := t.TempDir()
			goodSession(t, f, f.deps(dir))
			hits := f.idpHits.Load()
			d := f.deps(dir)
			secret.SetTestHooks(d.Secrets, func(string) string { t.Error("resolved secret on reuse"); return "" })
			goodSession(t, f, d)
			if f.idpHits.Load() != hits || f.queries.Load() != 2 {
				t.Fatal("reuse contacted IdP")
			}
			f.expired.Store(true)
			f.expiry.Store(expiry)
			goodSession(t, f, d)
			if f.otp.Load() != 1 || f.password.Load() != 1 || f.silent.Load() != 1 || f.acs.Load() != 2 || f.queries.Load() != 4 || f.oldCookies.Load() != 0 {
				t.Fatal("silent renewal counts")
			}
			f.expired.Store(true)
			f.ssoExpired.Store(true)
			goodSession(t, f, f.deps(dir))
			if f.otp.Load() != 2 || f.password.Load() != 2 || f.acs.Load() != 3 {
				t.Fatal("full renewal counts")
			}
		})
	}
}

func TestKibanaRetryLimitAndErrors(t *testing.T) {
	for _, expiry := range []int32{http.StatusUnauthorized, http.StatusOK, http.StatusFound} {
		t.Run(fmt.Sprint(expiry), func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			goodSession(t, f, d)
			f.expiry.Store(expiry)
			f.alwaysExpired.Store(true)
			_, body, err := runSession(t, f, d, KibanaOptions{})
			if !errors.Is(err, kibana.ErrExpired) || f.queries.Load() != 3 || f.acs.Load() != 2 || f.otp.Load() != 1 {
				t.Fatal("retry loop or wrong error")
			}
			if expiry != http.StatusUnauthorized && len(body) != 0 {
				t.Fatal("login page leaked")
			}
			if expiry == http.StatusUnauthorized && len(body) == 0 {
				t.Fatal("401 body missing")
			}
		})
	}
	for _, status := range []int32{http.StatusForbidden, http.StatusNotFound, http.StatusBadGateway} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			goodSession(t, f, d)
			f.status.Store(status)
			st, b, err := runSession(t, f, d, KibanaOptions{})
			if err != nil || st != int(status) || string(b) != "<html>upstream error</html>" || f.otp.Load() != 1 || f.acs.Load() != 1 {
				t.Fatal("error triggered login")
			}
		})
	}
	f := newSessionFixture(t)
	f.alwaysExpired.Store(true)
	f.expiry.Store(http.StatusOK)
	_, b, err := runSession(t, f, f.deps(t.TempDir()), KibanaOptions{})
	if err == nil || len(b) != 0 || f.acs.Load() != 1 || f.queries.Load() != 1 {
		t.Fatal("fresh login retried")
	}
}

var errTransport = errors.New("transport failed")

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errTransport
}

func TestKibanaSilentFailure(t *testing.T) {
	for _, transport := range []bool{false, true} {
		t.Run(fmt.Sprint(transport), func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			goodSession(t, f, d)
			f.expired.Store(true)
			if transport {
				d.HTTP = &http.Client{Transport: failingTransport{}}
			} else {
				f.idpStatus.Store(http.StatusBadGateway)
			}
			_, _, err := runSession(t, f, d, KibanaOptions{})
			if err == nil || transport && !errors.Is(err, errTransport) || f.password.Load() != 1 || f.otp.Load() != 1 {
				t.Fatal("silent failure fell through")
			}
		})
	}
}

func TestKibanaForceForgetRotate(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	goodSession(t, f, d)
	good := f.config()
	binding := session.Binding{Profile: "search", Username: good.Username, URL: good.URL, IdP: good.IdP, Origin: good.IdPOrigin}
	f.rotate.Store(true)
	goodSession(t, f, d)
	saved := d.Sessions.Load(context.Background(), binding)
	if saved == nil || saved.App[0].Value.Value != "rotated-private" {
		t.Fatal("rotation lost")
	}
	_, _, err := runSession(t, f, d, KibanaOptions{NewLogin: true})
	if err != nil || f.otp.Load() != 2 || f.silent.Load() != 0 {
		t.Fatal("new login reused cookies")
	}
	hits := f.idpHits.Load()
	secret.SetTestHooks(d.Secrets, func(string) string { t.Fatal("forget resolved secret"); return "" })
	for i := 0; i < 2; i++ {
		_, _, err = runSession(t, f, d, KibanaOptions{ForgetSession: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	if d.Sessions.Load(context.Background(), binding) != nil || f.idpHits.Load() != hits {
		t.Fatal("forget failed")
	}
}

func TestKibanaBinding(t *testing.T) {
	for _, field := range []string{"profile", "username", "url", "origin", "slash"} {
		t.Run(field, func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			goodSession(t, f, d)
			k := f.config()
			name := "search"
			switch field {
			case "profile":
				name = "other"
				b, _ := os.ReadFile(d.Sessions.Path("search"))
				_ = os.WriteFile(d.Sessions.Path(name), b, 0o600)
			case "username":
				k.Username = "other"
			case "url":
				k.URL += "/other"
			case "origin":
				k.IdPOrigin += "/"
			case "slash":
				k.URL += "/"
			}
			_, _, err := KibanaQuery(context.Background(), name, k, "_cat", nil, d, KibanaOptions{})
			if err != nil {
				t.Fatal(err)
			}
			want := int32(2)
			if field == "slash" {
				want = 1
			}
			if f.otp.Load() != want || f.oldCookies.Load() != 0 {
				t.Fatal("binding reused cookies")
			}
		})
	}
}

// TestHelperProcess runs only against the parent's fake TLS servers and temp dir.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("HEADVPN_SESSION_HELPER") != "1" {
		return
	}
	var cfg struct{ URL, IdPOrigin, Username string }
	if err := json.Unmarshal([]byte(os.Getenv("HEADVPN_SESSION_CONFIG")), &cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(10)
	}
	k := config.Kibana{URL: cfg.URL, IdPOrigin: cfg.IdPOrigin, Username: cfg.Username, IdP: "keycloak", Password: "env:PASSWORD", OTP: "env:OTP"}
	template := httptest.NewUnstartedServer(nil)
	template.StartTLS()
	client := template.Client()
	template.Close()
	r := secret.NewResolver(nil)
	secret.SetTestHooks(r, func(string) string { return "secret-private" })
	d := Deps{Secrets: r, Sessions: session.Store{Dir: os.Getenv("HEADVPN_SESSION_DIR")}, HTTP: client, AppTransport: client.Transport, Now: time.Now}
	ready := os.Getenv("HEADVPN_SESSION_READY")
	_ = os.WriteFile(ready, []byte("ready"), 0o600)
	for {
		if _, err := os.Stat(os.Getenv("HEADVPN_SESSION_START")); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _, err := KibanaQuery(context.Background(), "search", k, "_cat", nil, d, KibanaOptions{})
	if os.Getenv("HEADVPN_SESSION_REJECT") == "1" {
		if !Rejected(err) {
			fmt.Fprintln(os.Stderr, "expected rejection:", err)
			os.Exit(11)
		}
	} else if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(12)
	}
	os.Exit(0)
}

func TestKibanaSeparateProcesses(t *testing.T) {
	for _, mode := range []string{"empty", "expired", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			f := newSessionFixture(t)
			dir := t.TempDir()
			if mode == "expired" {
				goodSession(t, f, f.deps(dir))
				f.expired.Store(true)
			}
			f.delay.Store(int64(1500 * time.Millisecond))
			if mode == "rejected" {
				f.reject.Store(true)
			}
			k := f.config()
			cfg, _ := json.Marshal(struct{ URL, IdPOrigin, Username string }{k.URL, k.IdPOrigin, k.Username})
			start := filepath.Join(dir, "start")
			const n = 4
			commands := make([]*exec.Cmd, n)
			done := make([]chan error, n)
			outputs := make([]bytes.Buffer, n)
			for i := range commands {
				ready := filepath.Join(dir, fmt.Sprintf("ready-%d", i))
				cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
				cmd.Env = append(os.Environ(), "HEADVPN_SESSION_HELPER=1", "HEADVPN_SESSION_CONFIG="+string(cfg), "HEADVPN_SESSION_DIR="+dir, "HEADVPN_SESSION_READY="+ready, "HEADVPN_SESSION_START="+start)
				if mode == "rejected" {
					cmd.Env = append(cmd.Env, "HEADVPN_SESSION_REJECT=1")
				}
				commands[i] = cmd
				cmd.Stdout, cmd.Stderr = &outputs[i], &outputs[i]
				done[i] = make(chan error, 1)
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				go func(i int) { done[i] <- cmd.Wait() }(i)
				t.Cleanup(func() {
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
				})
			}
			deadline := time.Now().Add(15 * time.Second)
			for {
				count := 0
				for i := range commands {
					select {
					case err := <-done[i]:
						t.Fatalf("helper %d exited before start: %v; output: %s", i, err, outputs[i].String())
					default:
					}
					if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("ready-%d", i))); err == nil {
						count++
					}
				}
				if count == n {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("helpers did not start")
				}
				time.Sleep(20 * time.Millisecond)
			}
			_ = os.WriteFile(start, nil, 0o600)
			for i := range commands {
				if err := <-done[i]; err != nil {
					t.Errorf("helper %d: %v; output: %s", i, err, outputs[i].String())
				}
			}
			if f.password.Load() != 1 {
				t.Fatalf("password posts=%d", f.password.Load())
			}
			if mode == "expired" && f.silent.Load() != 1 {
				t.Fatalf("renewals=%d", f.silent.Load())
			}
			if mode == "rejected" {
				if f.otp.Load() != 0 {
					t.Fatal("OTP after rejection")
				}
				if _, err := os.Stat(f.deps(dir).Sessions.Path("search")); !os.IsNotExist(err) {
					t.Fatal("rejection stored session")
				}
				f.reject.Store(false)
				goodSession(t, f, f.deps(dir))
			}
		})
	}
}
