//go:build darwin

package secret

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"
)

// TestKeychainRoundTrip is opt-in so ordinary tests never touch a keychain.
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("HEADVPN_KEYCHAIN_TEST") != "1" {
		t.Skip("set HEADVPN_KEYCHAIN_TEST=1 with an unlocked keychain")
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	value := hex.EncodeToString(b)
	service := "headvpn-test-" + value
	t.Cleanup(func() {
		_ = exec.Command("/usr/bin/security", "delete-generic-password", "-s", service, "-a", "test").Run()
	})
	if err := Store(context.Background(), service, "test", value); err != nil {
		t.Fatal(err)
	}
	got, err := NewResolver(nil).keychain(context.Background(), service, "test")
	if err != nil || got != value {
		t.Fatal("keychain round trip failed")
	}
}
