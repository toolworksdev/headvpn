package vpn

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/toolworksdev/headvpn/internal/secret"
	"github.com/toolworksdev/headvpn/internal/session"
)

type afterResponse struct {
	base  http.RoundTripper
	after func()
}

func TestSaveFailureWarnsOnce(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	if err := os.Mkdir(d.Sessions.Path("search"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.rotate.Store(true)
	warnings := 0
	status, body, err := runSession(t, f, d, KibanaOptions{Warn: func(string) { warnings++ }})
	if err != nil || status != http.StatusOK || string(body) != "answer" || warnings != 1 {
		t.Fatalf("status=%d warnings=%d err=%v", status, warnings, err)
	}
}

func (a afterResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := a.base.RoundTrip(r)
	if err == nil {
		a.after()
	}
	return resp, err
}

func TestRotationNeverOverwritesNewerGeneration(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	goodSession(t, f, d)
	f.rotate.Store(true)
	k := f.config()
	b := session.Binding{Profile: "search", Username: k.Username, URL: k.URL, IdP: k.IdP, Origin: k.IdPOrigin}
	generation := session.Generation()
	d.AppTransport = afterResponse{base: d.AppTransport, after: func() {
		release, err := d.Sessions.Lock(context.Background(), "search", true)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		st := d.Sessions.Load(context.Background(), b)
		st.Generation = generation
		st.App[0].Value.Value = "newer-private"
		if err := d.Sessions.Save(context.Background(), st); err != nil {
			t.Fatal(err)
		}
	}}
	goodSession(t, f, d)
	st := d.Sessions.Load(context.Background(), b)
	if st.Generation != generation || st.App[0].Value.Value != "newer-private" {
		t.Fatal("older query overwrote newer login")
	}
}

func TestRotationSkipsBusyLock(t *testing.T) {
	f := newSessionFixture(t)
	d := f.deps(t.TempDir())
	goodSession(t, f, d)
	f.rotate.Store(true)
	release, err := d.Sessions.Lock(context.Background(), "search", true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	status, _, err := KibanaQuery(ctx, "search", f.config(), "_cat", nil, d, KibanaOptions{})
	if status != http.StatusOK || err != nil {
		t.Fatal("query waited for rotation lock")
	}
}

func TestMissingSecretFailsBeforeIdP(t *testing.T) {
	for _, field := range []string{"password", "totp_secret"} {
		t.Run(field, func(t *testing.T) {
			f := newSessionFixture(t)
			d := f.deps(t.TempDir())
			k := f.config()
			secret.SetTestHooks(d.Secrets, func(name string) string {
				if name == "MISSING" {
					return ""
				}
				return "secret-private"
			})
			if field == "password" {
				k.Password = "env:MISSING"
			} else {
				k.OTP = ""
				k.TOTPSecret = "env:MISSING"
			}
			_, _, err := KibanaQuery(context.Background(), "search", k, "_cat", nil, d, KibanaOptions{})
			if !errors.Is(err, secret.ErrNotFound) || f.idpHits.Load() != 0 || f.password.Load() != 0 {
				t.Fatal("missing secret reached IdP")
			}
		})
	}
}
