package config

import (
	"strings"
	"testing"
)

func TestBypassRoute(t *testing.T) {
	ip, mask, err := BypassRoute("198.41.192.0/20")
	if err != nil || ip != "198.41.192.0" || mask != "255.255.240.0" {
		t.Fatalf("got %q %q %v", ip, mask, err)
	}
	// Each of these would reach a root command line: all must be refused.
	for _, bad := range []string{
		"", "198.41.192.0", "198.41.200.1/20", "2606:4700:a0::/44", "0.0.0.0/0x",
		"198.41.192.0/20 --up /tmp/x", "--script-security 3", "example.com/24",
	} {
		if _, _, err := BypassRoute(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOpenVPNBypassInConfig(t *testing.T) {
	base := `
[profiles.lin]
backend = "aws-openvpn"
ovpn = "/etc/headvpn/work.ovpn"
idp = "keycloak"
idp_origin = "https://idp.example.com"
username = "ana@example.com"
password = "env:PW"
totp_secret = "env:SEED"
bypass = ["198.41.192.0/20"]
`
	c, err := Load(write(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Profiles["lin"].Bypass; len(got) != 1 || got[0] != "198.41.192.0/20" {
		t.Fatalf("bypass = %v", got)
	}
	bad := strings.Replace(base, `"198.41.192.0/20"`, `"198.41.192.0/20 --up /tmp/x"`, 1)
	if _, err := Load(write(t, bad)); err == nil {
		t.Fatal("a bypass entry that is not a CIDR was accepted")
	}
}
