package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"pnet/enroll"
	"pnet/service"

	"github.com/urfave/cli/v2"
)

func JoinCommand() *cli.Command {
	return &cli.Command{
		Name:      "join",
		Usage:     "enroll this machine with an enroll server and write key, certificate and pnet.yml",
		ArgsUsage: "<pnetjoin://... token>",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "dir", Value: "/etc/pnet", Usage: "directory for node.key, node.crt, ca files and pnet.yml"},
			&cli.StringFlag{Name: "name", Usage: "requested peername (default: sanitized hostname)"},
			&cli.StringFlag{Name: "authkey", Usage: "pre-auth key (overrides the key embedded in the token)"},
			&cli.BoolFlag{Name: "force-config", Usage: "overwrite an existing pnet.yml"},
			&cli.DurationFlag{Name: "timeout", Value: time.Hour, Usage: "how long to wait for approval"},
		},
		Action: func(ctx *cli.Context) error {
			if ctx.NArg() != 1 {
				return fmt.Errorf("usage: pnet join [flags] <token>")
			}
			tok, err := enroll.ParseToken(ctx.Args().First())
			if err != nil {
				return err
			}
			if key := ctx.String("authkey"); key != "" {
				tok.AuthKey = key
			}
			hostname, _ := os.Hostname()
			name := ctx.String("name")
			if name == "" {
				name = sanitizePeerName(hostname)
			}
			if name == "" {
				return fmt.Errorf("cannot derive a peername from hostname; pass --name")
			}
			runCtx, cancel := contextWithTimeout(ctx, ctx.Duration("timeout"))
			defer cancel()
			result, err := enroll.Join(runCtx, enroll.JoinOptions{
				Token:       tok,
				Dir:         ctx.String("dir"),
				PeerName:    name,
				Hostname:    hostname,
				ForceConfig: ctx.Bool("force-config"),
				Out:         ctx.App.Writer,
			})
			if err != nil {
				return err
			}
			w := ctx.App.Writer
			fmt.Fprintf(w, "enrolled as %s\n", result.PeerName)
			if result.ConfigWritten {
				fmt.Fprintf(w, "wrote %s\nstart with: pnet -c %s\n", result.ConfigPath, result.ConfigPath)
			} else {
				fmt.Fprintf(w, "kept existing %s (use --force-config to regenerate); certificate files were updated\n", result.ConfigPath)
			}
			return nil
		},
	}
}

var invalidPeerNameChars = regexp.MustCompile(`[^a-z0-9-]+`)

func sanitizePeerName(hostname string) string {
	name := strings.ToLower(strings.SplitN(hostname, ".", 2)[0])
	name = invalidPeerNameChars.ReplaceAllString(name, "-")
	name = strings.Trim(name, "-")
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}

func EnrollCommand() *cli.Command {
	configFlag := &cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: "pnet.yml", Usage: "config file of the daemon running enroll_server"}
	jsonFlag := &cli.BoolFlag{Name: "json", Usage: "output JSON"}
	return &cli.Command{
		Name:  "enroll",
		Usage: "manage node enrollment on the running enroll server",
		Subcommands: []*cli.Command{
			{
				Name:  "list",
				Usage: "list pending enroll requests",
				Flags: []cli.Flag{configFlag, jsonFlag},
				Action: func(ctx *cli.Context) error {
					var pending []enroll.PendingView
					if err := adminCall(ctx, http.MethodGet, "pending", nil, &pending); err != nil {
						return err
					}
					if ctx.Bool("json") {
						return printJSON(ctx.App.Writer, pending)
					}
					tw := tabwriter.NewWriter(ctx.App.Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(tw, "CODE\tPEERNAME\tHOSTNAME\tREMOTE\tAGE\tNOTE")
					for _, p := range pending {
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Code, p.PeerName, p.Hostname, p.Remote, time.Since(p.CreatedAt).Round(time.Second), p.Conflict)
					}
					return tw.Flush()
				},
			},
			{
				Name:      "approve",
				Usage:     "approve a pending request by verification code or id",
				ArgsUsage: "<code|id>",
				Flags: []cli.Flag{
					configFlag,
					&cli.StringSliceFlag{Name: "group", Usage: "group(s) for the node; defaults to enroll_server.default_groups"},
					&cli.BoolFlag{Name: "force", Usage: "replace an existing node with the same peername and revoke its certificates"},
				},
				Action: func(ctx *cli.Context) error {
					ref, err := oneArg(ctx)
					if err != nil {
						return err
					}
					var rec enroll.NodeRecord
					if err := adminCall(ctx, http.MethodPost, "approve", enroll.AdminApproveRequest{Ref: ref, Groups: ctx.StringSlice("group"), Force: ctx.Bool("force")}, &rec); err != nil {
						return err
					}
					_, err = fmt.Fprintf(ctx.App.Writer, "approved %s groups=%s not_after=%s\n", rec.PeerName, strings.Join(rec.Groups, ","), rec.NotAfter().Format(time.RFC3339))
					return err
				},
			},
			{
				Name:      "reject",
				Usage:     "reject a pending request",
				ArgsUsage: "<code|id>",
				Flags:     []cli.Flag{configFlag, &cli.StringFlag{Name: "reason"}},
				Action: func(ctx *cli.Context) error {
					ref, err := oneArg(ctx)
					if err != nil {
						return err
					}
					return adminCall(ctx, http.MethodPost, "reject", enroll.AdminRejectRequest{Ref: ref, Reason: ctx.String("reason")}, nil)
				},
			},
			{
				Name:  "nodes",
				Usage: "list enrolled nodes",
				Flags: []cli.Flag{configFlag, jsonFlag},
				Action: func(ctx *cli.Context) error {
					var nodes []enroll.NodeRecord
					if err := adminCall(ctx, http.MethodGet, "nodes", nil, &nodes); err != nil {
						return err
					}
					if ctx.Bool("json") {
						return printJSON(ctx.App.Writer, nodes)
					}
					tw := tabwriter.NewWriter(ctx.App.Writer, 0, 0, 2, ' ', 0)
					fmt.Fprintln(tw, "PEERNAME\tSTATUS\tGROUPS\tHOSTNAME\tNOT_AFTER")
					for _, n := range nodes {
						notAfter := "-"
						if t := n.NotAfter(); !t.IsZero() {
							notAfter = t.Format(time.RFC3339)
						}
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", n.PeerName, n.Status, strings.Join(n.Groups, ","), n.Hostname, notAfter)
					}
					return tw.Flush()
				},
			},
			{
				Name:      "revoke",
				Usage:     "revoke all certificates of a node and publish a CRL to the mesh",
				ArgsUsage: "<peername>",
				Flags:     []cli.Flag{configFlag},
				Action: func(ctx *cli.Context) error {
					name, err := oneArg(ctx)
					if err != nil {
						return err
					}
					if err := adminCall(ctx, http.MethodPost, "revoke", enroll.AdminRevokeRequest{PeerName: name}, nil); err != nil {
						return err
					}
					_, err = fmt.Fprintf(ctx.App.Writer, "revoked %s\n", name)
					return err
				},
			},
			{
				Name:      "rename",
				Usage:     "rename an active enrolled node's certificate peername",
				ArgsUsage: "<old-peername>",
				Flags: []cli.Flag{
					configFlag,
					&cli.StringFlag{Name: "name", Required: true, Usage: "new peername"},
					jsonFlag,
				},
				Action: func(ctx *cli.Context) error {
					old, err := oneArg(ctx)
					if err != nil {
						return err
					}
					var rec enroll.NodeRecord
					req := enroll.AdminRenamePeerRequest{PeerName: old, NewPeerName: ctx.String("name")}
					if err := adminCall(ctx, http.MethodPost, "rename-peer", req, &rec); err != nil {
						return err
					}
					if ctx.Bool("json") {
						return printJSON(ctx.App.Writer, rec)
					}
					_, err = fmt.Fprintf(ctx.App.Writer, "renamed %s -> %s\n", old, rec.PeerName)
					return err
				},
			},
			{
				Name:      "set-groups",
				Usage:     "update an active enrolled node's groups, revoking its current certificate(s)",
				ArgsUsage: "<peername>",
				Flags: []cli.Flag{
					configFlag,
					&cli.StringSliceFlag{Name: "group", Required: true, Usage: "new group(s) for the node; may be specified multiple times"},
				},
				Action: func(ctx *cli.Context) error {
					name, err := oneArg(ctx)
					if err != nil {
						return err
					}
					var rec enroll.NodeRecord
					if err := adminCall(ctx, http.MethodPost, "set-groups", enroll.AdminSetGroupsRequest{PeerName: name, Groups: ctx.StringSlice("group")}, &rec); err != nil {
						return err
					}
					_, err = fmt.Fprintf(ctx.App.Writer, "updated %s groups=%s\n", rec.PeerName, strings.Join(rec.Groups, ","))
					return err
				},
			},
			{
				Name:  "token",
				Usage: "print a join token (manual approval required)",
				Flags: []cli.Flag{configFlag},
				Action: func(ctx *cli.Context) error {
					var resp enroll.AdminTokenResponse
					if err := adminCall(ctx, http.MethodGet, "token", nil, &resp); err != nil {
						return err
					}
					_, err := fmt.Fprintln(ctx.App.Writer, resp.Token)
					return err
				},
			},
			{
				Name:  "authkey",
				Usage: "manage pre-auth keys (auto-approve)",
				Subcommands: []*cli.Command{
					{
						Name:  "create",
						Usage: "create a pre-auth key and print a join token embedding it",
						Flags: []cli.Flag{
							configFlag,
							&cli.StringSliceFlag{Name: "group", Usage: "group(s) granted to nodes joining with this key"},
							&cli.BoolFlag{Name: "reusable", Usage: "allow multiple nodes to use the key"},
							&cli.DurationFlag{Name: "ttl", Value: 24 * time.Hour, Usage: "key lifetime"},
							&cli.StringFlag{Name: "desc", Usage: "description"},
						},
						Action: func(ctx *cli.Context) error {
							var resp enroll.AdminAuthKeyResponse
							req := enroll.AdminAuthKeyRequest{
								Groups:      ctx.StringSlice("group"),
								Reusable:    ctx.Bool("reusable"),
								TTL:         ctx.Duration("ttl").String(),
								Description: ctx.String("desc"),
							}
							if err := adminCall(ctx, http.MethodPost, "authkey-create", req, &resp); err != nil {
								return err
							}
							_, err := fmt.Fprintf(ctx.App.Writer, "id:    %s\nkey:   %s\ntoken: %s\n", resp.Info.ID, resp.Key, resp.Token)
							return err
						},
					},
					{
						Name:  "list",
						Usage: "list pre-auth keys",
						Flags: []cli.Flag{configFlag, jsonFlag},
						Action: func(ctx *cli.Context) error {
							var keys []enroll.AuthKey
							if err := adminCall(ctx, http.MethodGet, "authkeys", nil, &keys); err != nil {
								return err
							}
							if ctx.Bool("json") {
								return printJSON(ctx.App.Writer, keys)
							}
							tw := tabwriter.NewWriter(ctx.App.Writer, 0, 0, 2, ' ', 0)
							fmt.Fprintln(tw, "ID\tGROUPS\tREUSABLE\tUSES\tEXPIRES\tDESCRIPTION")
							for _, k := range keys {
								fmt.Fprintf(tw, "%s\t%s\t%t\t%d\t%s\t%s\n", k.ID, strings.Join(k.Groups, ","), k.Reusable, k.Uses, k.ExpiresAt.Format(time.RFC3339), k.Description)
							}
							return tw.Flush()
						},
					},
					{
						Name:      "delete",
						Usage:     "delete a pre-auth key",
						ArgsUsage: "<id>",
						Flags:     []cli.Flag{configFlag},
						Action: func(ctx *cli.Context) error {
							id, err := oneArg(ctx)
							if err != nil {
								return err
							}
							return adminCall(ctx, http.MethodPost, "authkey-delete", enroll.AdminDeleteAuthKeyRequest{ID: id}, nil)
						},
					},
				},
			},
		},
	}
}

func adminCall(ctx *cli.Context, method, op string, body, out any) error {
	runCtx, cancel := contextWithTimeout(ctx, 15*time.Second)
	defer cancel()
	return service.EnrollAdminRequest(runCtx, ctx.String("config"), method, op, body, out)
}

func oneArg(ctx *cli.Context) (string, error) {
	if ctx.NArg() != 1 {
		// urfave/cli stops parsing flags at the first positional argument.
		// Tail() (not Slice()[1:]) so that a missing argument does not panic.
		for _, arg := range ctx.Args().Tail() {
			if strings.HasPrefix(arg, "-") {
				return "", fmt.Errorf("flags must come before the argument, e.g. pnet enroll %s [flags] <arg>", ctx.Command.Name)
			}
		}
		return "", fmt.Errorf("expected exactly one argument")
	}
	return ctx.Args().First(), nil
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
