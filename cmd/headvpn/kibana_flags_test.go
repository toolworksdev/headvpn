package main

import (
	"bytes"
	"testing"
)

func TestKibanaFlagUsage(t *testing.T) {
	for _, args := range [][]string{
		{"version", "--new-login"}, {"status", "--forget-session"}, {"sso", "name", "--new-login=false"},
		{"kibana", "name", "--new-login", "--forget-session"}, {"kibana", "name", "path", "--forget-session"},
		{"kibana", "name", "--forget-session", "--body=-"}, {"kibana", "name", "--forget-session", "--body="},
	} {
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != exitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}
