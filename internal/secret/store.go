package secret

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var safeItem = regexp.MustCompile(`^[A-Za-z0-9_./+=:@-]+$`)

// Read distinguishes a missing item from an unavailable keychain so callers
// never replace an encryption key after a service failure.
func Read(ctx context.Context, service, account string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return read(ctx, runtime.GOOS, service, account, runCommand)
}

func read(ctx context.Context, platform, service, account string, run func(context.Context, string, ...string) ([]byte, error)) (string, error) {
	var out []byte
	var err error
	missingCode := 44
	switch platform {
	case "darwin":
		out, err = run(ctx, "/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w")
	case "linux":
		missingCode = 1
		out, err = run(ctx, "secret-tool", "lookup", "service", service, "account", account)
	default:
		return "", errNoKeychain
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == missingCode && (platform == "darwin" || len(out) == 0 && len(ee.Stderr) == 0) {
			return "", ErrNotFound
		}
		return "", errors.New("keychain read failed")
	}
	v := strings.TrimRight(string(out), "\r\n")
	if v == "" {
		return "", ErrNotFound
	}
	return v, nil
}

// Store writes without putting the value in argv or command output.
func Store(ctx context.Context, service, account, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return store(ctx, runtime.GOOS, service, account, value, func(ctx context.Context, name string, args []string, input string) error {
		c := exec.CommandContext(ctx, name, args...)
		c.Stdin = strings.NewReader(input)
		return c.Run()
	}, func(ctx context.Context) (string, error) { return NewResolver(nil).keychain(ctx, service, account) })
}

func store(ctx context.Context, platform, service, account, value string, run func(context.Context, string, []string, string) error, read func(context.Context) (string, error)) error {
	if !safeItem.MatchString(service) || !safeItem.MatchString(account) || !safeItem.MatchString(value) {
		return errors.New("unsafe keychain item")
	}
	var err error
	switch platform {
	case "darwin":
		err = run(ctx, "/usr/bin/security", []string{"-i"}, "add-generic-password -U -s "+service+" -a "+account+" -w "+value+"\n")
		if err == nil {
			var got string
			got, err = read(ctx)
			if got != value {
				err = errors.New("keychain verification failed")
			}
		}
	case "linux":
		err = run(ctx, "secret-tool", []string{"store", "--label", service + "/" + account, "service", service, "account", account}, value)
	default:
		return errNoKeychain
	}
	if err != nil {
		return errors.New("keychain write failed")
	}
	return nil
}
