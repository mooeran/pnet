package cli

import (
	"bytes"
	"strings"
	"testing"

	"pnet/config"

	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/bcrypt"
)

func runWebUICLI(stdin string, args ...string) (string, error) {
	var out bytes.Buffer
	app := &cli.App{
		Name:      "pnet",
		Reader:    strings.NewReader(stdin),
		Writer:    &out,
		ErrWriter: &bytes.Buffer{},
		Commands:  []*cli.Command{WebUICommand()},
	}
	err := app.Run(append([]string{"pnet", "webui"}, args...))
	return strings.TrimSpace(out.String()), err
}

func TestWebUIHashPasswordFlag(t *testing.T) {
	hash, err := runWebUICLI("", "hash-password", "--password", "correct-horse-battery")
	if err != nil {
		t.Fatalf("hash-password failed: %v", err)
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		t.Fatalf("bcrypt.Cost failed for %q: %v", hash, err)
	}
	if cost < bcrypt.DefaultCost {
		t.Fatalf("cost = %d, want >= %d", cost, bcrypt.DefaultCost)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("correct-horse-battery")); err != nil {
		t.Fatalf("hash does not verify original password: %v", err)
	}
	cfg := config.WebUIConfig{Enabled: true, PasswordHash: hash}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("generated hash rejected by WebUIConfig.Validate: %v", err)
	}
}

func TestWebUIHashPasswordStdin(t *testing.T) {
	hash, err := runWebUICLI("my-piped-password\n", "hash-password")
	if err != nil {
		t.Fatalf("hash-password from stdin failed: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("my-piped-password")); err != nil {
		t.Fatalf("hash does not verify stdin password: %v", err)
	}
}

func TestWebUIHashPasswordTooShort(t *testing.T) {
	_, err := runWebUICLI("", "hash-password", "--password", "short")
	if err == nil {
		t.Fatalf("expected error for short password")
	}
	if !strings.Contains(err.Error(), "at least 8") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWebUIGenToken(t *testing.T) {
	t1, err := runWebUICLI("", "gen-token")
	if err != nil {
		t.Fatalf("gen-token 1 failed: %v", err)
	}
	t2, err := runWebUICLI("", "gen-token")
	if err != nil {
		t.Fatalf("gen-token 2 failed: %v", err)
	}
	if len(t1) < 32 {
		t.Fatalf("token too short: %q", t1)
	}
	if t1 == t2 {
		t.Fatalf("expected distinct tokens, got identical %q", t1)
	}
	cfg := config.WebUIConfig{Enabled: true, Token: t1}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("generated token rejected by WebUIConfig.Validate: %v", err)
	}
}
