package session

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/toolworksdev/headvpn/internal/secret"
)

// Binding identifies the profile and endpoints allowed to reuse a session.
type Binding struct{ Profile, Username, URL, IdP, Origin string }

// State holds the generation and both cookie jars.
type State struct {
	Binding    Binding
	Generation string
	App, IdP   []Cookie
}

// KeyStore reads and writes the encryption key.
type KeyStore interface {
	Read(context.Context) (string, error)
	Write(context.Context, string) error
}

// SystemKeyStore uses the OS keychain.
type SystemKeyStore struct{}

// Read returns the session encryption key.
func (SystemKeyStore) Read(ctx context.Context) (string, error) {
	return secret.Read(ctx, "headvpn", "session-key")
}

// Write stores the session encryption key.
func (SystemKeyStore) Write(ctx context.Context, v string) error {
	return secret.Store(ctx, "headvpn", "session-key", v)
}

// CachedKeys remembers successful key reads and writes for this process.
// Missing keys and read errors are never cached.
func CachedKeys(keys KeyStore) KeyStore { return &keyHolder{keys: keys} }

type keyHolder struct {
	mu    sync.Mutex
	keys  KeyStore
	value string
}

// Read returns the session encryption key.
func (k *keyHolder) Read(ctx context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.value != "" {
		return k.value, nil
	}
	v, err := k.keys.Read(ctx)
	if err == nil {
		k.value = v
	}
	return v, err
}

// Write stores the session encryption key.
func (k *keyHolder) Write(ctx context.Context, v string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.keys.Write(ctx, v); err != nil {
		return err
	}
	k.value = v
	return nil
}

// Store persists sessions in a private directory.
type Store struct {
	Dir  string
	Keys KeyStore
}
type envelope struct {
	Format string
	Data   []byte
}

// Prepare creates or restricts the session directory.
func (s Store) Prepare() error {
	if s.Dir == "" {
		return errors.New("session directory unavailable")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return errors.New("cannot create session directory")
	}
	st, err := os.Lstat(s.Dir)
	if err != nil || !st.IsDir() {
		return errors.New("invalid session directory")
	}
	return os.Chmod(s.Dir, 0o700)
}

// Path returns the profile session filename.
func (s Store) Path(name string) string {
	sum := sha256.Sum256([]byte(name))
	return filepath.Join(s.Dir, hex.EncodeToString(sum[:16])+".json")
}

// Lock acquires the profile advisory lock.
func (s Store) Lock(ctx context.Context, name string, wait bool) (func(), error) {
	if err := s.Prepare(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return Lock(ctx, s.Path(name)+".lock", wait)
}

func readPrivate(path string) []byte {
	st, err := os.Lstat(path)
	if err != nil || !private(st) {
		return nil
	}
	f, err := openPrivate(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !private(current) || !os.SameFile(st, current) {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(f, 8<<20))
	return b
}

func (s Store) key(ctx context.Context, create bool) []byte {
	if s.Keys == nil {
		return nil
	}
	read := func() (string, error) {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return s.Keys.Read(c)
	}
	v, err := read()
	if errors.Is(err, secret.ErrNotFound) && create {
		release, e := Lock(ctx, filepath.Join(s.Dir, "key.lock"), true)
		if e != nil {
			return nil
		}
		defer release()
		v, err = read()
		if errors.Is(err, secret.ErrNotFound) {
			b := make([]byte, 32)
			if _, e = rand.Read(b); e != nil {
				return nil
			}
			v = hex.EncodeToString(b)
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = s.Keys.Write(c, v)
			cancel()
		}
	}
	if err != nil {
		return nil
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 {
		return nil
	}
	return b
}

func aead(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	g, _ := cipher.NewGCM(b)
	return g
}

// Load returns a matching session or nil when unavailable.
func (s Store) Load(ctx context.Context, b Binding) *State {
	if s.Prepare() != nil {
		return nil
	}
	var e envelope
	if json.Unmarshal(readPrivate(s.Path(b.Profile)), &e) != nil {
		return nil
	}
	data := e.Data
	switch e.Format {
	case "aes-256-gcm":
		g := aead(s.key(ctx, false))
		if g == nil || len(data) < g.NonceSize() {
			return nil
		}
		var err error
		data, err = g.Open(nil, data[:g.NonceSize()], data[g.NonceSize():], nil)
		if err != nil {
			return nil
		}
	case "plain":
	default:
		return nil
	}
	var st State
	if json.Unmarshal(data, &st) != nil || st.Binding != b || st.Generation == "" {
		return nil
	}
	return &st
}

func atomicWrite(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".session-")
	if err != nil {
		return errors.New("cannot write session")
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err != nil {
		f.Close()
		return errors.New("cannot write session")
	}
	if f.Close() != nil {
		return errors.New("cannot close session")
	}
	if os.Rename(f.Name(), path) != nil {
		return errors.New("cannot replace session")
	}
	return nil
}

// Save atomically stores the session.
func (s Store) Save(ctx context.Context, st *State) error {
	if err := s.Prepare(); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return errors.New("cannot encode session")
	}
	e := envelope{Format: "plain", Data: b}
	if g := aead(s.key(ctx, true)); g != nil {
		n := make([]byte, g.NonceSize())
		if _, err = rand.Read(n); err != nil {
			return errors.New("cannot encrypt session")
		}
		e.Format = "aes-256-gcm"
		e.Data = g.Seal(n, n, b, nil)
	}
	b, _ = json.Marshal(e)
	return atomicWrite(s.Path(st.Binding.Profile), b)
}

// Generation returns a random login identifier.
func Generation() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }

// Reject records when credentials were rejected.
func (s Store) Reject(name string, now time.Time) error {
	b, _ := json.Marshal(now)
	return atomicWrite(s.Path(name)+".rejected", b)
}

// RejectedSince reports a rejection at or after since.
func (s Store) RejectedSince(name string, since time.Time) bool {
	var t time.Time
	return json.Unmarshal(readPrivate(s.Path(name)+".rejected"), &t) == nil && !t.Before(since)
}

// ClearRejection removes the rejection marker.
func (s Store) ClearRejection(name string) error {
	err := os.Remove(s.Path(name) + ".rejected")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Forget removes the session and rejection marker.
func (s Store) Forget(name string) error {
	err := os.Remove(s.Path(name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot remove session")
	}
	return s.ClearRejection(name)
}
