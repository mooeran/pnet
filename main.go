package main

import (
	"os"
	"time"

	"pnet/build"
	ptcli "pnet/cli"
	"pnet/service"

	log "github.com/sirupsen/logrus"
	"github.com/urfave/cli/v2"
)

func main() {
	app := &cli.App{
		Name:    "pnet",
		Usage:   "libp2p-based tunnel runtime",
		Version: build.AppVersion(),
		// CustomAppHelpTemplate: "",
		HideHelpCommand: false,
		HideHelp:        false,
		HideVersion:     false,
		OnUsageError: func(context *cli.Context, err error, isSubcommand bool) error {
			return err
		},
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: "pnet.yml", Usage: "config file location"},
			&cli.StringFlag{Name: "cert-file", Usage: "override p2p.node_cert_file"},
			&cli.StringFlag{Name: "key-file", Usage: "override p2p.node_key_file"},
			&cli.BoolFlag{Name: "print-identity", Usage: "print peername/peerid from cert and key, then exit"},
			&cli.StringFlag{Name: "log-file", Usage: "write logs to this file (rotated); overrides log.file in config"},
			&cli.StringFlag{Name: "log-level", Usage: "log level: trace/debug/info/warn/error; overrides log.level in config"},
		},
		Action: service.Run,
		Commands: []*cli.Command{
			ptcli.CertCommand(),
			ptcli.JoinCommand(),
			ptcli.EnrollCommand(),
			ptcli.WebUICommand(),
			{
				Name:   "ping",
				Usage:  "resolve a peername via center and ping the target node",
				Action: service.RunPing,
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: "pnet.yml", Usage: "config file location"},
					&cli.StringFlag{Name: "cert-file", Usage: "override p2p.node_cert_file"},
					&cli.StringFlag{Name: "key-file", Usage: "override p2p.node_key_file"},
					&cli.StringFlag{Name: "target", Aliases: []string{"t"}, Usage: "target peername", Required: true},
				},
			},
			{
				Name:   "peers",
				Usage:  "print connected peers and registry snapshot from the running daemon; falls back to a direct member-sync query for non-root configs when no daemon is reachable",
				Action: service.RunPeers,
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: "pnet.yml", Usage: "config file location; identifies the running daemon to query"},
					&cli.StringFlag{Name: "cert-file", Usage: "override p2p.node_cert_file (network fallback only)"},
					&cli.StringFlag{Name: "key-file", Usage: "override p2p.node_key_file (network fallback only)"},
					&cli.DurationFlag{Name: "wait", Value: 2 * time.Second, Usage: "wait for member-sync before collecting status (network fallback only)"},
					&cli.DurationFlag{Name: "timeout", Value: 15 * time.Second, Usage: "total timeout for the peers query"},
					&cli.BoolFlag{Name: "json", Usage: "output JSON"},
				},
			},
		},
	}
	app.Setup()
	if err := app.Run(os.Args); err != nil {
		log.Error(err)
	}
}
