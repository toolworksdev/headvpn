package secret

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestStoreStdin(t *testing.T) {
	for _, platform := range []string{"darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			calls := 0
			err := store(context.Background(), platform, "test-service", "test-account", "private-value", func(_ context.Context, name string, args []string, input string) error {
				calls++
				if strings.Contains(strings.Join(args, " "), "private-value") || !strings.Contains(input, "private-value") {
					t.Fatal("value not confined to stdin")
				}
				return nil
			}, func(context.Context) (string, error) { return "private-value", nil })
			if err != nil || calls != 1 {
				t.Fatal(err)
			}
		})
	}
	err := store(context.Background(), "darwin", "service", "account", "private", func(context.Context, string, []string, string) error { return nil }, func(context.Context) (string, error) { return "", errors.New("private") })
	if err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("readback failure not sanitized")
	}
	for _, v := range []string{"x\ny", "x y", "x\"y", "x;y"} {
		if store(context.Background(), "darwin", "service", "account", v, nil, nil) == nil {
			t.Fatal("unsafe input")
		}
	}
}
