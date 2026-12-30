package kibana

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestExpiryClassification(t *testing.T) {
	for _, tc := range []struct {
		name            string
		status          int
		ctype, body     string
		expired, hidden bool
	}{
		{"401", http.StatusUnauthorized, "application/json", `{"error":1}`, true, false},
		{"301", http.StatusMovedPermanently, "text/plain", "redirect", true, true}, {"302", http.StatusFound, "text/plain", "redirect", true, true}, {"303", http.StatusSeeOther, "text/plain", "redirect", true, true},
		{"html type", http.StatusOK, "text/html; charset=utf-8", "login", true, true},
		{"html sniff", http.StatusOK, "text/plain", " \ufeff\n<HTML>login", true, true},
		{"doctype", http.StatusOK, "application/json", "\ufeff<!DOCTYPE HTML>login", true, true},
		{"403", http.StatusForbidden, "text/html", "<html>error", false, false}, {"404", http.StatusNotFound, "text/html", "<html>error", false, false}, {"502", http.StatusBadGateway, "text/html", "<html>error", false, false},
		{"cat", http.StatusOK, "text/plain", "green index", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", tc.ctype)
				w.Header().Set("Location", "/login")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			c, _ := New(s.URL, s.URL)
			c.SetTransport(s.Client().Transport)
			st, b, err := c.Get(context.Background(), "_cat", nil)
			if st != tc.status || errors.Is(err, ErrExpired) != tc.expired || hits.Load() != 1 {
				t.Fatalf("status=%d err=%v hits=%d", st, err, hits.Load())
			}
			if tc.hidden && len(b) != 0 || !tc.hidden && string(b) != tc.body {
				t.Fatal("wrong body")
			}
		})
	}
}

func Test307And308(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, external := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/%v", status, external), func(t *testing.T) {
				var externalHits atomic.Int32
				other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { externalHits.Add(1) }))
				defer other.Close()
				s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/answer" {
						if r.Method != "POST" {
							t.Error("lost method")
						}
						fmt.Fprint(w, "answer")
						return
					}
					dest := "/answer"
					if external {
						dest = other.URL
					}
					http.Redirect(w, r, dest, status)
				}))
				defer s.Close()
				c, _ := New(s.URL, s.URL)
				c.SetTransport(s.Client().Transport)
				_, b, err := c.Get(context.Background(), "_cat", nil)
				if external {
					if !errors.Is(err, ErrExpired) || len(b) != 0 || externalHits.Load() != 0 {
						t.Fatal("external redirect followed")
					}
				} else if err != nil || string(b) != "answer" {
					t.Fatal("same-origin redirect failed")
				}
			})
		}
	}
}
