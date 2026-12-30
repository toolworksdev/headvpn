package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/toolworksdev/headvpn/internal/secret"
)

type keys struct {
	value  string
	err    error
	writes int
}

func (k *keys) Read(context.Context) (string, error) {
	if k.err != nil {
		return "", k.err
	}
	if k.value == "" {
		return "", secret.ErrNotFound
	}
	return k.value, nil
}

func (k *keys) Write(_ context.Context, v string) error { k.writes++; k.value = v; return nil }

func TestStorage(t *testing.T) {
	ctx := context.Background()
	k := &keys{}
	s := Store{Dir: t.TempDir(), Keys: k}
	b := Binding{Profile: "search", Username: "reader", URL: "https://app.example", IdP: "keycloak", Origin: "https://idp.example"}
	st := &State{Binding: b, Generation: Generation(), App: []Cookie{{URL: b.URL, Value: http.Cookie{Name: "app", Value: "cookie-private"}}}}
	if err := s.Save(ctx, st); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(s.Path(b.Profile))
	if strings.Contains(string(raw), "cookie-private") || !strings.Contains(string(raw), "aes-256-gcm") {
		t.Fatal("unencrypted")
	}
	if got := s.Load(ctx, b); got == nil || got.App[0].Value.Value != "cookie-private" {
		t.Fatal("round trip")
	}
	var damaged envelope
	_ = json.Unmarshal(raw, &damaged)
	damaged.Data[len(damaged.Data)-1] ^= 1
	corrupt, _ := json.Marshal(damaged)
	_ = os.WriteFile(s.Path(b.Profile), corrupt, 0o600)
	if s.Load(ctx, b) != nil {
		t.Fatal("corrupt ciphertext accepted")
	}
	_ = os.WriteFile(s.Path(b.Profile), raw, 0o600)
	for _, change := range []func(*Binding){func(b *Binding) { b.Username = "other" }, func(b *Binding) { b.URL += "/other" }, func(b *Binding) { b.IdP = "other" }, func(b *Binding) { b.Origin += "/other" }} {
		wrong := b
		change(&wrong)
		if s.Load(ctx, wrong) != nil {
			t.Fatal("binding accepted")
		}
	}
	other := b
	other.Profile = "other"
	if err := os.WriteFile(s.Path(other.Profile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if s.Load(ctx, other) != nil {
		t.Fatal("copied profile accepted")
	}
	k.value = strings.Repeat("01", 32)
	if s.Load(ctx, b) != nil {
		t.Fatal("wrong key accepted")
	}
	k.err = errors.New("unavailable")
	if err := s.Save(ctx, st); err != nil {
		t.Fatal(err)
	}
	if k.writes != 1 {
		t.Fatal("overwrote unavailable key")
	}
	if s.Load(ctx, b) == nil {
		t.Fatal("fallback missing")
	}
	if runtime.GOOS == "windows" {
		return
	}
	_ = os.Chmod(s.Dir, 0o755)
	if err := s.Prepare(); err != nil {
		t.Fatal(err)
	}
	ds, _ := os.Stat(s.Dir)
	fs, _ := os.Stat(s.Path(b.Profile))
	if ds.Mode().Perm() != 0o700 || fs.Mode().Perm() != 0o600 {
		t.Fatal("permissions")
	}
	_ = os.Chmod(s.Path(b.Profile), 0o644)
	if s.Load(ctx, b) != nil {
		t.Fatal("wide mode accepted")
	}
	_ = os.Remove(s.Path(b.Profile))
	target := filepath.Join(t.TempDir(), "target")
	_ = os.WriteFile(target, raw, 0o600)
	if err := os.Symlink(target, s.Path(b.Profile)); err != nil {
		t.Fatal(err)
	}
	if s.Load(ctx, b) != nil {
		t.Fatal("symlink accepted")
	}
}

type sharedKeys struct {
	mu     sync.Mutex
	value  string
	writes int
}

func (k *sharedKeys) Read(context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.value == "" {
		return "", secret.ErrNotFound
	}
	return k.value, nil
}

func (k *sharedKeys) Write(_ context.Context, v string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.value = v
	k.writes++
	return nil
}

func TestProfilesShareOneEncryptionKey(t *testing.T) {
	k := &sharedKeys{}
	s := Store{Dir: t.TempDir(), Keys: k}
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two", "three"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			st := &State{Binding: Binding{Profile: name}, Generation: Generation()}
			if err := s.Save(context.Background(), st); err != nil {
				t.Error(err)
			}
		}(name)
	}
	wg.Wait()
	if k.writes != 1 {
		t.Fatalf("key writes=%d", k.writes)
	}
	for _, name := range []string{"one", "two", "three"} {
		if s.Load(context.Background(), Binding{Profile: name}) == nil {
			t.Fatal("profile encrypted with a discarded key")
		}
	}
}

func TestJar(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	u, _ := url.Parse("https://app.example/a/page")
	j := NewJar(clock, nil)
	j.SetCookies(u, []*http.Cookie{{Name: "x", Value: "first", MaxAge: 60, Secure: true}, {Name: "aws-waf-token", Value: "excluded"}})
	j.SetCookies(u, []*http.Cookie{{Name: "x", Value: "second", Path: "/a", MaxAge: 60, Secure: true}})
	saved := j.Snapshot()
	if len(saved) != 1 || saved[0].Value.Value != "second" || saved[0].Value.MaxAge != 0 || saved[0].Value.Expires != now.Add(time.Minute) {
		t.Fatalf("bad snapshot: %d", len(saved))
	}
	r := NewJar(clock, saved)
	for _, target := range []string{"https://child.app.example/a/page", "https://app.example/b/page", "http://app.example/a/page"} {
		v, _ := url.Parse(target)
		if len(r.Cookies(v)) != 0 {
			t.Fatal("cookie scope lost")
		}
	}
	if len(r.Cookies(u)) != 1 {
		t.Fatal("host-only cookie lost")
	}
	r.SetCookies(u, []*http.Cookie{{Name: "x", Path: "/a", MaxAge: -1}})
	if len(r.Snapshot()) != 0 || len(r.Cookies(u)) != 0 {
		t.Fatal("deletion lost")
	}
	now = now.Add(2 * time.Minute)
	if len(j.Snapshot()) != 0 {
		t.Fatal("expired cookie saved")
	}
	for _, c := range j.Cookies(u) {
		if c.Name == "x" {
			t.Fatal("expired cookie sent")
		}
	}
	j.SetCookies(u, []*http.Cookie{{Name: "x", Value: "root", Path: "/", Domain: "app.example"}, {Name: "x", Value: "path", Path: "/a"}})
	if len(j.Snapshot()) != 2 {
		t.Fatal("paths collapsed")
	}
	child, _ := url.Parse("https://child.app.example/")
	if len(NewJar(clock, j.Snapshot()).Cookies(child)) != 1 {
		t.Fatal("domain lost")
	}
}

func TestLockCancellationAndTry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	release, err := Lock(context.Background(), path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Lock(context.Background(), path, false); !errors.Is(err, ErrBusy) {
		t.Fatal("try lock did not fail")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err = Lock(ctx, path, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("lock ignored cancellation")
	}
	release()
	release, err = Lock(context.Background(), path, false)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err = os.Stat(path); err != nil {
		t.Fatal("lock file removed")
	}
}

func TestSavedCookieURLContainsOnlyOriginAndPath(t *testing.T) {
	u, _ := url.Parse("https://user:password@app.example/a/page?SAMLRequest=private#session-code")
	j := NewJar(nil, nil)
	j.SetCookies(u, []*http.Cookie{{Name: "app", Value: "cookie"}})
	saved := j.Snapshot()
	if len(saved) != 1 || saved[0].URL != "https://app.example/a/page" {
		t.Fatal("saved sensitive URL components")
	}
	if len(NewJar(nil, saved).Cookies(u)) != 1 {
		t.Fatal("restored cookie lost")
	}
}

type countingKeys struct {
	keys
	reads int
}

func (k *countingKeys) Read(ctx context.Context) (string, error) { k.reads++; return k.keys.Read(ctx) }

func TestKeyHolderCachesOnlySuccess(t *testing.T) {
	ctx := context.Background()
	source := &countingKeys{}
	holder := CachedKeys(source)
	for i := 0; i < 2; i++ {
		if _, err := holder.Read(ctx); !errors.Is(err, secret.ErrNotFound) {
			t.Fatal(err)
		}
	}
	if source.reads != 2 {
		t.Fatal("cached missing key")
	}
	source.value = strings.Repeat("01", 32)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := holder.Read(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if source.reads != 3 {
		t.Fatal("successful key read was not memoized")
	}
	s := Store{Dir: t.TempDir(), Keys: holder}
	st := &State{Binding: Binding{Profile: "search"}, Generation: Generation()}
	if err := s.Save(ctx, st); err != nil {
		t.Fatal(err)
	}
	s.Load(ctx, st.Binding)
	s.Load(ctx, st.Binding)
	if source.reads != 3 {
		t.Fatal("load/save reread key")
	}
	created := &countingKeys{}
	s.Keys = CachedKeys(created)
	if err := s.Save(ctx, st); err != nil {
		t.Fatal(err)
	}
	s.Load(ctx, st.Binding)
	if created.reads != 2 || created.writes != 1 {
		t.Fatal("created key was not memoized")
	}
}
