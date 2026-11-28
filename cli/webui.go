package cli

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/bcrypt"
)

const (
	minWebUIPasswordLen = 8
	maxBcryptPassword   = 72
	webUITokenBytes     = 32
)

func WebUICommand() *cli.Command {
	return &cli.Command{
		Name:  "webui",
		Usage: "web UI authentication helpers",
		Subcommands: []*cli.Command{
			{
				Name:  "hash-password",
				Usage: "generate a bcrypt hash for web_ui.password_hash",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "password",
						Usage: "plaintext password (if omitted, reads one line from stdin)",
					},
				},
				Action: func(ctx *cli.Context) error {
					var password string
					if ctx.IsSet("password") {
						password = ctx.String("password")
					} else {
						r := ctx.App.Reader
						if r == nil {
							r = os.Stdin
						}
						line, err := bufio.NewReader(r).ReadString('\n')
						if err != nil && err != io.EOF {
							return fmt.Errorf("read password: %w", err)
						}
						password = strings.TrimRight(line, "\r\n")
					}
					if len(password) < minWebUIPasswordLen {
						return fmt.Errorf("password must be at least %d characters", minWebUIPasswordLen)
					}
					if len([]byte(password)) > maxBcryptPassword {
						return fmt.Errorf("password must not exceed %d bytes", maxBcryptPassword)
					}
					hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
					if err != nil {
						return fmt.Errorf("hash password: %w", err)
					}
					_, err = fmt.Fprintln(ctx.App.Writer, string(hash))
					return err
				},
			},
			{
				Name:  "gen-token",
				Usage: "generate a random 256-bit static token for web_ui.token",
				Action: func(ctx *cli.Context) error {
					buf := make([]byte, webUITokenBytes)
					if _, err := io.ReadFull(rand.Reader, buf); err != nil {
						return fmt.Errorf("generate token: %w", err)
					}
					token := base64.RawURLEncoding.EncodeToString(buf)
					_, err := fmt.Fprintln(ctx.App.Writer, token)
					return err
				},
			},
		},
	}
}
