package cli

import (
	"context"
	"time"

	"github.com/urfave/cli/v2"
)

func contextWithTimeout(ctx *cli.Context, d time.Duration) (context.Context, context.CancelFunc) {
	parent := ctx.Context
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, d)
}
