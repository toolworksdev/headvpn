package keycloak

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSilentNeverPosts(t *testing.T) {
	for _, page := range []string{`<form id="kc-form-login"><input name="username"><input name="password"></form>`, `<form><input name="otp"></form>`, `<span class="kc-feedback-text">error</span>`, `<title>unexpected</title>`} {
		t.Run(page, func(t *testing.T) {
			var posts atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					posts.Add(1)
				}
				fmt.Fprint(w, page)
			}))
			defer s.Close()
			l := Login{Origin: s.URL, Client: s.Client(), SilentOnly: true, Password: "never", OTP: func() (string, error) { t.Fatal("OTP called"); return "", nil }}
			_, err := l.Run(context.Background(), s.URL)
			if !errors.Is(err, ErrSSOExpired) || errors.Is(err, ErrRejected) || posts.Load() != 0 {
				t.Fatalf("err=%v posts=%d", err, posts.Load())
			}
		})
	}
}
