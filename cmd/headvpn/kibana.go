package main

import (
	"context"
	"fmt"
	"io"

	"github.com/toolworksdev/headvpn/internal/config"
	"github.com/toolworksdev/headvpn/internal/vpn"
)

// kibanaGet logs in to one [kibana.<name>] app and sends one read-only
// request. The response body goes to stdout untouched; nothing secret is
// ever printed (no password, code, cookie or assertion).
func kibanaGet(ctx context.Context, name string, k config.Kibana, path string, body []byte, deps vpn.Deps, options vpn.KibanaOptions, stdout, stderr io.Writer) int {
	options.Warn = func(s string) { fmt.Fprintln(stderr, "headvpn: warning:", s) }
	status, out, err := vpn.KibanaQuery(ctx, name, k, path, body, deps, options)
	if len(out) > 0 {
		_, _ = stdout.Write(out)
		if out[len(out)-1] != '\n' {
			fmt.Fprintln(stdout)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "headvpn:", err)
		if vpn.Rejected(err) {
			return exitRejected
		}
		return exitError
	}
	if options.ForgetSession {
		fmt.Fprintln(stderr, "headvpn: local Kibana session forgotten")
		return exitOK
	}
	if status/100 != 2 {
		fmt.Fprintf(stderr, "headvpn: GET %s answered HTTP %d\n", path, status)
		return exitError
	}
	return exitOK
}
