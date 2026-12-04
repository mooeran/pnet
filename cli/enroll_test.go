package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

// runEnroll runs the enroll command with args, returning the error without
// letting urfave/cli's default ExitErrHandler call os.Exit and kill the test.
func runEnroll(args ...string) error {
	app := &cli.App{
		Writer:    io.Discard,
		ErrWriter: io.Discard,
		Commands:  []*cli.Command{EnrollCommand()},
		// Errors must not reach the admin call, which needs a real state file.
		ExitErrHandler: func(*cli.Context, error) {},
	}
	return app.Run(append([]string{"pnet", "enroll"}, args...))
}

func TestOneArg(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		// A missing argument used to panic with "slice bounds out of range
		// [1:0]" because oneArg sliced Args().Slice()[1:] on an empty slice.
		{"no argument", []string{"approve"}, "expected exactly one argument"},
		{"flag only", []string{"approve", "--group", "g"}, "expected exactly one argument"},
		{"two arguments", []string{"approve", "first", "second"}, "expected exactly one argument"},
		{"flag after argument", []string{"approve", "code", "--group", "g"}, "flags must come before the argument"},
		{"set-groups missing group", []string{"set-groups", "node1"}, "Required flag"},
		{"set-groups missing arg", []string{"set-groups", "--group", "ops"}, "expected exactly one argument"},
		{"set-groups flag after arg", []string{"set-groups", "--group", "ops", "node1", "--config", "pnet.yml"}, "flags must come before the argument"},
		{"rename missing name", []string{"rename", "node1"}, "Required flag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := runEnroll(tc.args...)
			if err == nil {
				t.Fatalf("want error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %q", tc.want, err)
			}
		})
	}
}
