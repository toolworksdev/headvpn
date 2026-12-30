package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/toolworksdev/headvpn/internal/config"
	"github.com/toolworksdev/headvpn/internal/secret"
	"github.com/toolworksdev/headvpn/internal/session"
	"github.com/toolworksdev/headvpn/internal/vpn"
)

func TestKibanaOutputContract(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusBadGateway} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(status)
				fmt.Fprint(w, "<html>login</html>")
			}))
			defer s.Close()
			k := config.Kibana{URL: s.URL, IdPOrigin: s.URL, IdP: "keycloak", Username: "reader"}
			store := session.Store{Dir: t.TempDir()}
			binding := session.Binding{Profile: "search", URL: k.URL, Origin: k.IdPOrigin, IdP: k.IdP, Username: k.Username}
			if err := store.Save(context.Background(), &session.State{Binding: binding, Generation: session.Generation()}); err != nil {
				t.Fatal(err)
			}
			d := vpn.Deps{Sessions: store, HTTP: s.Client(), AppTransport: s.Client().Transport}
			var out, stderr bytes.Buffer
			code := kibanaGet(context.Background(), "search", k, "_cat", nil, d, vpn.KibanaOptions{}, &out, &stderr)
			if code != exitError {
				t.Fatalf("exit=%d", code)
			}
			if status == http.StatusOK || status == http.StatusUnauthorized {
				if out.Len() != 0 {
					t.Fatal("login page on stdout")
				}
			} else if !strings.Contains(out.String(), "<html>login</html>") {
				t.Fatal("error response missing")
			}
			for _, sensitive := range []string{"secret-private", "app-private", "sso-private", "assertion-private"} {
				if strings.Contains(out.String()+stderr.String(), sensitive) {
					t.Fatal("secret in output")
				}
			}
		})
	}
}

func TestKibanaRejectionExitAndRedaction(t *testing.T) {
	const sensitive = "password-private"
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sso", Value: "cookie-private"})
		fmt.Fprintf(w, `<form id="kc-form-login" action="/password"><input name="username"><input name="password"></form><span class="kc-feedback-text">%s</span>`, "Invalid authenticator code")
	}))
	defer idp.Close()
	app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, idp.URL, http.StatusFound) }))
	defer app.Close()
	resolver := secret.NewResolver(nil)
	secret.SetTestHooks(resolver, func(string) string { return sensitive })
	d := vpn.Deps{Secrets: resolver, Sessions: session.Store{Dir: t.TempDir()}, HTTP: idp.Client(), AppTransport: app.Client().Transport}
	k := config.Kibana{URL: app.URL, IdPOrigin: idp.URL, IdP: "keycloak", Username: "reader", Password: "env:PW"}
	var out, stderr bytes.Buffer
	code := kibanaGet(context.Background(), "search", k, "_cat", nil, d, vpn.KibanaOptions{}, &out, &stderr)
	if code != exitRejected || out.Len() != 0 || !strings.Contains(stderr.String(), "Invalid authenticator code") {
		t.Fatalf("exit=%d, missing IdP rejection message", code)
	}
	for _, value := range []string{sensitive, "cookie-private", "assertion-private"} {
		if strings.Contains(out.String()+stderr.String(), value) {
			t.Fatal("secret in output")
		}
	}
}
