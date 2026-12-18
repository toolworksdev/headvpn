// Package config reads ~/.config/headvpn/config.toml.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Profile is one VPN the tool can bring up.
type Profile struct {
	// Backend: "aws-official" (AWS VPN Client 6.x on macOS) or "aws-openvpn"
	// (the OpenVPN shipped with AWS VPN Client 5.x for Linux).
	Backend string `toml:"backend"`
	// AWSProfile is the profile name inside the AWS VPN Client (aws-official).
	AWSProfile string `toml:"aws_profile"`
	// AWSCLI overrides the path to the aws-vpn-client CLI (aws-official).
	AWSCLI string `toml:"aws_cli"`

	// OVPN is the client profile exported from AWS (aws-openvpn).
	OVPN string `toml:"ovpn"`
	// AWSOpenVPNDir holds acvc-openvpn and configure-dns (aws-openvpn).
	AWSOpenVPNDir string `toml:"aws_openvpn_dir"`
	// Platform is reported to the endpoint as UV_AWS_CLIENT_PLATFORM.
	Platform string `toml:"platform"`
	// ClientVersion is reported as UV_AWS_CLIENT_APP_VER (default: installed package).
	ClientVersion string `toml:"client_version"`
	// FIPS loads AWS's bundled OpenSSL FIPS configuration, like the GUI (default true).
	FIPS *bool `toml:"fips"`

	// PritunlProfile is the profile id or exact name in `pritunl-client list` (pritunl).
	PritunlProfile string `toml:"pritunl_profile"`
	// PritunlCLI overrides the path to pritunl-client (pritunl).
	PritunlCLI string `toml:"pritunl_cli"`
	// PritunlMode is "ovpn" or "wg"; empty lets the client decide (pritunl).
	PritunlMode string `toml:"pritunl_mode"`

	// IdP: "keycloak", "entra" (pritunl only), or empty (pritunl only: the
	// login URL is handed to a person).
	IdP       string `toml:"idp"`
	IdPOrigin string `toml:"idp_origin"`
	Username  string `toml:"username"`
	// Secret references (keychain:, env:, cmd:, prompt:). Never literal values.
	Password   string `toml:"password"`
	TOTPSecret string `toml:"totp_secret"`
	// OTP is an alternative to TOTPSecret, e.g. "prompt:" to type the code.
	OTP string `toml:"otp"`

	ConnectTimeout duration `toml:"connect_timeout"`

	// Bypass (aws-openvpn): IPv4 CIDRs that keep using the gateway the host
	// had before the VPN, so a full-tunnel profile does not cut services that
	// must stay reachable (e.g. the edge of a Cloudflare tunnel).
	Bypass []string `toml:"bypass"`

	// Exclusive (default true): connecting this profile first disconnects
	// any other connected profile. Two profiles stay up together only when
	// both set exclusive = false.
	Exclusive *bool `toml:"exclusive"`
}

// IsExclusive reports whether the profile may not share the machine with
// another connected profile.
func (p Profile) IsExclusive() bool { return p.Exclusive == nil || *p.Exclusive }

type duration struct{ time.Duration }

func (d *duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

// Timeout returns the connect timeout or a default.
func (p Profile) Timeout() time.Duration {
	if p.ConnectTimeout.Duration > 0 {
		return p.ConnectTimeout.Duration
	}
	return 2 * time.Minute
}

// SSO is one `aws sso login` this tool may answer. The table key is the name
// of an [sso-session] (or a [profile]) in the AWS CLI config: only the names
// listed here can be logged in.
type SSO struct {
	// IdP: "keycloak" or "entra" — the IdP the IAM Identity Center
	// directory is federated with (SAML).
	IdP       string `toml:"idp"`
	IdPOrigin string `toml:"idp_origin"`
	Username  string `toml:"username"`
	// Secret references (keychain:, env:, cmd:, prompt:). Never literal values.
	Password   string `toml:"password"`
	TOTPSecret string `toml:"totp_secret"`
	OTP        string `toml:"otp"`
	// AWSCLI overrides the path to the aws CLI.
	AWSCLI string `toml:"aws_cli"`
	// VerifyProfile is the AWS profile used to check the login with
	// `sts get-caller-identity`; default: the first profile of the session.
	VerifyProfile string `toml:"verify_profile"`
	// LoginTimeout bounds the whole login (default 2m).
	LoginTimeout duration `toml:"login_timeout"`
}

// Timeout returns the login timeout or a default.
func (s SSO) Timeout() time.Duration {
	if s.LoginTimeout.Duration > 0 {
		return s.LoginTimeout.Duration
	}
	return 2 * time.Minute
}

// AsProfile exposes the IdP fields with the shape the IdP builders take.
func (s SSO) AsProfile() Profile {
	return Profile{IdP: s.IdP, IdPOrigin: s.IdPOrigin, Username: s.Username,
		Password: s.Password, TOTPSecret: s.TOTPSecret, OTP: s.OTP}
}

func (s SSO) validate() error {
	switch s.IdP {
	case "keycloak":
		if s.IdPOrigin == "" {
			return errors.New("keycloak needs idp_origin")
		}
	case "entra":
		if s.TOTPSecret == "" && s.OTP == "" {
			return errors.New("entra needs totp_secret or otp (only verification codes can be answered)")
		}
	case "":
		return errors.New("idp is required (keycloak or entra)")
	default:
		return fmt.Errorf("unknown idp %q", s.IdP)
	}
	if s.Username == "" || s.Password == "" {
		return errors.New("username and password are required")
	}
	if s.TOTPSecret != "" && s.OTP != "" {
		return errors.New("set totp_secret or otp, not both")
	}
	return nil
}

// Kibana is one Kibana / OpenSearch Dashboards app this tool may log in to
// with SAML, to send read-only requests through its console proxy.
type Kibana struct {
	// IdP: only "keycloak" for now — the IdP the Kibana SAML realm trusts.
	IdP       string `toml:"idp"`
	IdPOrigin string `toml:"idp_origin"`
	// URL is the base of the Kibana app, e.g. https://search.example.com/_plugin/kibana
	URL      string `toml:"url"`
	Username string `toml:"username"`
	// Secret references (keychain:, env:, cmd:, prompt:). Never literal values.
	Password   string `toml:"password"`
	TOTPSecret string `toml:"totp_secret"`
	OTP        string `toml:"otp"`
	// LoginTimeout bounds the login plus the request (default 2m).
	LoginTimeout duration `toml:"login_timeout"`
}

// Timeout returns the timeout or a default.
func (k Kibana) Timeout() time.Duration {
	if k.LoginTimeout.Duration > 0 {
		return k.LoginTimeout.Duration
	}
	return 2 * time.Minute
}

// AsProfile exposes the IdP fields with the shape the IdP builders take.
func (k Kibana) AsProfile() Profile {
	return Profile{IdP: k.IdP, IdPOrigin: k.IdPOrigin, Username: k.Username,
		Password: k.Password, TOTPSecret: k.TOTPSecret, OTP: k.OTP}
}

func (k Kibana) validate() error {
	switch k.IdP {
	case "keycloak":
		if k.IdPOrigin == "" {
			return errors.New("keycloak needs idp_origin")
		}
	case "":
		return errors.New("idp is required (keycloak)")
	default:
		return fmt.Errorf("idp %q is not supported for kibana (keycloak only)", k.IdP)
	}
	u, err := url.Parse(k.URL)
	if k.URL == "" || err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("url must be the https base of the Kibana app")
	}
	if k.Username == "" || k.Password == "" {
		return errors.New("username and password are required")
	}
	if k.TOTPSecret != "" && k.OTP != "" {
		return errors.New("set totp_secret or otp, not both")
	}
	return nil
}

// Config is the whole file.
type Config struct {
	Profiles map[string]Profile `toml:"profiles"`
	SSO      map[string]SSO     `toml:"sso"`
	Kibana   map[string]Kibana  `toml:"kibana"`
}

// DefaultPath is $XDG_CONFIG_HOME/headvpn/config.toml or ~/.config/headvpn/config.toml.
func DefaultPath() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "headvpn", "config.toml")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "headvpn", "config.toml")
}

// Load reads and validates the file.
func Load(path string) (*Config, error) {
	var c Config
	if err := checkPerm(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no config at %s (see README: Configuration)", path)
		}
		return nil, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, fmt.Errorf("%s: unknown keys %v", path, und)
	}
	for name, p := range c.Profiles {
		if err := p.validate(); err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
	}
	for name, s := range c.SSO {
		if err := s.validate(); err != nil {
			return nil, fmt.Errorf("sso %q: %w", name, err)
		}
	}
	for name, k := range c.Kibana {
		if err := k.validate(); err != nil {
			return nil, fmt.Errorf("kibana %q: %w", name, err)
		}
	}
	return &c, nil
}

// UseFIPS reports whether AWS's FIPS OpenSSL configuration is loaded.
func (p Profile) UseFIPS() bool { return p.FIPS == nil || *p.FIPS }

// Names returns the profile names, sorted.
func (c *Config) Names() []string {
	var n []string
	for k := range c.Profiles {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func (p Profile) validate() error {
	switch p.Backend {
	case "aws-official":
		if p.AWSProfile == "" {
			return errors.New("aws_profile is required")
		}
	case "aws-openvpn":
		if !strings.HasPrefix(p.OVPN, "/") { // a Linux path, whatever OS validates the file
			return errors.New("ovpn must be the absolute path of the client profile exported from AWS")
		}
		if p.OTP == "prompt:" {
			return errors.New("aws-openvpn runs in the background: otp = \"prompt:\" cannot be answered; use totp_secret")
		}
		for _, c := range p.Bypass {
			if _, _, err := BypassRoute(c); err != nil {
				return err
			}
		}
	case "pritunl":
		if p.PritunlProfile == "" {
			return errors.New("pritunl_profile is required (id or name from `pritunl-client list`)")
		}
		if p.PritunlMode != "" && p.PritunlMode != "ovpn" && p.PritunlMode != "wg" {
			return fmt.Errorf("pritunl_mode %q must be ovpn or wg", p.PritunlMode)
		}
	case "":
		return errors.New("backend is required")
	default:
		return fmt.Errorf("unknown backend %q", p.Backend)
	}
	switch p.IdP {
	case "":
		if p.Backend != "pritunl" {
			return errors.New("idp is required")
		}
	case "entra":
		if p.Backend != "pritunl" {
			return errors.New("idp entra is supported with backend pritunl only")
		}
		if p.Username == "" || p.Password == "" {
			return errors.New("entra needs username and password")
		}
		if p.TOTPSecret == "" && p.OTP == "" {
			return errors.New("entra needs totp_secret or otp (only verification codes can be answered)")
		}
		if p.TOTPSecret != "" && p.OTP != "" {
			return errors.New("set totp_secret or otp, not both")
		}
	case "keycloak":
		if p.IdPOrigin == "" || p.Username == "" || p.Password == "" {
			return errors.New("keycloak needs idp_origin, username and password")
		}
		if p.TOTPSecret != "" && p.OTP != "" {
			return errors.New("set totp_secret or otp, not both")
		}
	default:
		return fmt.Errorf("unknown idp %q", p.IdP)
	}
	return nil
}

// BypassRoute turns an IPv4 CIDR into the network and dotted mask of an
// OpenVPN "route <network> <mask> net_gateway". Anything else is rejected:
// the value ends up on the command line of a process that runs as root.
func BypassRoute(cidr string) (network, mask string, err error) {
	ip, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ip.To4() == nil {
		return "", "", fmt.Errorf("bypass %q: want an IPv4 CIDR such as 198.41.192.0/20", cidr)
	}
	if !ip.Equal(n.IP) {
		return "", "", fmt.Errorf("bypass %q: host bits set (did you mean %s?)", cidr, n)
	}
	return n.IP.String(), net.IP(n.Mask).String(), nil
}
