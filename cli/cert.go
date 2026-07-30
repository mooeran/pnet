package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"pnet/pki"

	"github.com/urfave/cli/v2"
)

func CertCommand() *cli.Command {
	return &cli.Command{
		Name:  "cert",
		Usage: "offline certificate tooling",
		Subcommands: []*cli.Command{
			issueCommand(),
			keygenCommand(),
			genCACommand(),
			regenCACommand(),
			genIntermediateCACommand(),
			inspectCertCommand(),
			verifyCertCommand(),
			peerIDCommand(),
			csrCommand(),
			signCommand(),
			crlCheckCommand(),
			genCRLCommand(),
		},
	}
}

func issueCommand() *cli.Command {
	return &cli.Command{
		Name:  "issue",
		Usage: "issue a signed node certificate, generating the private key only when absent",
		Description: "Combines keygen + csr + sign: reuses an existing private key when --out-key " +
			"already exists, otherwise generates a new one, then builds a CSR in-memory and signs it " +
			"with the given CA. No intermediate CSR file is written to disk.",
		Flags: []cli.Flag{
			requiredStringFlag("peername"),
			requiredStringFlag("ca-cert"),
			requiredStringFlag("ca-key"),
			requiredStringFlag("out-cert"),
			requiredStringFlag("out-key"),
			&cli.StringSliceFlag{Name: "group", Usage: "group(s) this node belongs to; may be specified multiple times"},
			&cli.StringFlag{Name: "roles", Usage: "comma-separated node roles, e.g. policy-admin,config-admin"},
			&cli.IntFlag{Name: "days", Value: 365, Usage: "validity in days"},
			&cli.BoolFlag{
				Name:  "append-ca-chain",
				Usage: "append the CA cert file to the issued cert (builds the full chain for intermediate-CA setups)",
			},
		},
		Action: func(ctx *cli.Context) error {
			peerID, err := pki.IssueNodeCert(
				ctx.String("out-key"),
				ctx.String("out-cert"),
				ctx.String("peername"),
				ctx.StringSlice("group"),
				ctx.String("ca-cert"),
				ctx.String("ca-key"),
				ctx.Int("days"),
				parseRoles(ctx.String("roles")),
			)
			if err != nil {
				return err
			}
			if ctx.Bool("append-ca-chain") {
				if err := pki.AppendCertChain(ctx.String("out-cert"), ctx.String("ca-cert")); err != nil {
					return err
				}
			}
			data, err := pki.MarshalJSON(map[string]any{
				"peername":  ctx.String("peername"),
				"peerid":    peerID,
				"cert_file": ctx.String("out-cert"),
				"key_file":  ctx.String("out-key"),
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func keygenCommand() *cli.Command {
	return &cli.Command{
		Name:  "keygen",
		Usage: "generate a libp2p private key for node identity",
		Flags: []cli.Flag{requiredStringFlag("out")},
		Action: func(ctx *cli.Context) error {
			peerID, err := pki.GenerateNodeKey(ctx.String("out"))
			if err != nil {
				return err
			}
			data, err := pki.MarshalJSON(map[string]any{"key_file": ctx.String("out"), "peerid": peerID})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func genCACommand() *cli.Command {
	return &cli.Command{
		Name:  "gen-ca",
		Usage: "generate a self-signed CA certificate for the trust domain",
		Flags: []cli.Flag{
			requiredStringFlag("peername"),
			requiredStringFlag("out-cert"),
			requiredStringFlag("out-key"),
			&cli.StringSliceFlag{Name: "group", Usage: "group(s) for the CA; may be specified multiple times"},
			&cli.IntFlag{Name: "days", Value: 3650, Usage: "validity in days"},
			&cli.IntFlag{
				Name:  "max-path-len",
				Value: -1,
				Usage: "basicConstraints pathLenConstraint: -1=unlimited (default), 0=leaf-only, N=at most N more CA levels",
			},
		},
		Action: func(ctx *cli.Context) error {
			result, err := pki.GenerateCA(
				ctx.String("out-cert"),
				ctx.String("out-key"),
				ctx.String("peername"),
				ctx.StringSlice("group"),
				ctx.Int("days"),
				ctx.Int("max-path-len"),
			)
			if err != nil {
				return err
			}
			data, err := pki.MarshalJSON(result)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func regenCACommand() *cli.Command {
	return &cli.Command{
		Name:  "regen-ca",
		Usage: "re-sign a CA certificate from an existing private key (stable peerid)",
		Flags: []cli.Flag{
			requiredStringFlag("peername"),
			requiredStringFlag("cert"),
			requiredStringFlag("key"),
			&cli.StringSliceFlag{Name: "group", Usage: "group(s) for the CA; may be specified multiple times"},
			&cli.IntFlag{Name: "days", Value: 3650, Usage: "validity in days"},
			&cli.IntFlag{
				Name:  "max-path-len",
				Value: -1,
				Usage: "basicConstraints pathLenConstraint: -1=unlimited (default), 0=leaf-only, N=at most N more CA levels",
			},
		},
		Action: func(ctx *cli.Context) error {
			result, err := pki.RegenerateCACert(
				ctx.String("cert"),
				ctx.String("key"),
				ctx.String("peername"),
				ctx.StringSlice("group"),
				ctx.Int("days"),
				ctx.Int("max-path-len"),
			)
			if err != nil {
				return err
			}
			data, err := pki.MarshalJSON(result)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func genIntermediateCACommand() *cli.Command {
	return &cli.Command{
		Name:  "gen-intermediate-ca",
		Usage: "generate an intermediate CA signed by a parent CA",
		Description: "Creates a new CA key pair and issues a CA certificate signed by the given parent CA. " +
			"The output cert file contains only the intermediate CA certificate. " +
			"When issuing node certs with this intermediate CA, use --append-ca-chain to build a full cert chain.",
		Flags: []cli.Flag{
			requiredStringFlag("peername"),
			requiredStringFlag("ca-cert"),
			requiredStringFlag("ca-key"),
			requiredStringFlag("out-cert"),
			requiredStringFlag("out-key"),
			&cli.StringSliceFlag{Name: "group", Usage: "group(s) for the CA; may be specified multiple times"},
			&cli.IntFlag{Name: "days", Value: 1825, Usage: "validity in days"},
			&cli.IntFlag{
				Name:  "max-path-len",
				Value: 0,
				Usage: "basicConstraints pathLenConstraint: 0=leaf-only (default), N=at most N more CA levels, -1=unlimited",
			},
		},
		Action: func(ctx *cli.Context) error {
			result, err := pki.GenerateIntermediateCA(
				ctx.String("out-cert"),
				ctx.String("out-key"),
				ctx.String("peername"),
				ctx.StringSlice("group"),
				ctx.String("ca-cert"),
				ctx.String("ca-key"),
				ctx.Int("days"),
				ctx.Int("max-path-len"),
			)
			if err != nil {
				return err
			}
			data, err := pki.MarshalJSON(result)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func inspectCertCommand() *cli.Command {
	return &cli.Command{
		Name:  "inspect",
		Usage: "inspect certificate identity fields",
		Flags: []cli.Flag{requiredStringFlag("cert")},
		Action: func(ctx *cli.Context) error {
			certs, err := pki.LoadCertificateFile(ctx.String("cert"))
			if err != nil {
				return err
			}
			data, err := pki.MarshalIdentity(certs[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func verifyCertCommand() *cli.Command {
	return &cli.Command{
		Name:  "verify",
		Usage: "verify certificate chain, CRL, and peerid binding",
		Flags: []cli.Flag{
			requiredStringFlag("cert"),
			requiredStringSliceFlag("ca"),
			&cli.StringSliceFlag{Name: "crl", Usage: "CRL file paths"},
			&cli.StringFlag{Name: "key", Usage: "private key file for peerid verification"},
			&cli.StringFlag{Name: "peername", Usage: "expected peername"},
		},
		Action: func(ctx *cli.Context) error {
			result, err := pki.VerifyCertificate(pki.VerifyOptions{
				CertFile: ctx.String("cert"),
				CAFiles:  ctx.StringSlice("ca"),
				CRLFiles: ctx.StringSlice("crl"),
				KeyFile:  ctx.String("key"),
			})
			if err != nil {
				return err
			}
			if expected := ctx.String("peername"); expected != "" && result.Identity.PeerName != expected {
				return fmt.Errorf("peername mismatch: cert=%s expected=%s", result.Identity.PeerName, expected)
			}
			data, err := pki.MarshalJSON(result)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func peerIDCommand() *cli.Command {
	return &cli.Command{
		Name:  "peerid",
		Usage: "derive libp2p peerid from a private key",
		Flags: []cli.Flag{requiredStringFlag("key")},
		Action: func(ctx *cli.Context) error {
			peerID, err := pki.PeerIDFromPrivateKeyFile(ctx.String("key"))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, peerID)
			return err
		},
	}
}

func csrCommand() *cli.Command {
	return &cli.Command{
		Name:  "csr",
		Usage: "generate a certificate signing request",
		Flags: []cli.Flag{
			requiredStringFlag("key"),
			requiredStringFlag("peername"),
			&cli.StringSliceFlag{Name: "group", Usage: "group(s); may be specified multiple times"},
			&cli.StringFlag{Name: "peerid", Usage: "peerid override; defaults to derived key peerid"},
			&cli.StringFlag{Name: "roles", Usage: "comma-separated node roles, e.g. policy-admin,config-admin"},
			&cli.StringFlag{Name: "out", Usage: "output file, defaults to stdout"},
		},
		Action: func(ctx *cli.Context) error {
			csr, err := pki.CreateCSR(ctx.String("key"), ctx.String("peername"), ctx.StringSlice("group"), ctx.String("peerid"), parseRoles(ctx.String("roles")))
			if err != nil {
				return err
			}
			return writeOrStdout(ctx.String("out"), csr)
		},
	}
}

func signCommand() *cli.Command {
	return &cli.Command{
		Name:  "sign",
		Usage: "sign a node certificate offline",
		Flags: []cli.Flag{
			requiredStringFlag("ca-cert"),
			requiredStringFlag("ca-key"),
			requiredStringFlag("csr"),
			requiredStringFlag("out"),
			&cli.IntFlag{Name: "days", Value: 365, Usage: "validity in days"},
		},
		Action: func(ctx *cli.Context) error {
			return pki.SignCSR(ctx.String("ca-cert"), ctx.String("ca-key"), ctx.String("csr"), ctx.String("out"), ctx.Int("days"))
		},
	}
}

func crlCheckCommand() *cli.Command {
	return &cli.Command{
		Name:  "crl-check",
		Usage: "check whether a certificate is revoked by a CRL",
		Flags: []cli.Flag{
			requiredStringFlag("cert"),
			requiredStringFlag("crl"),
		},
		Action: func(ctx *cli.Context) error {
			certs, err := pki.LoadCertificateFile(ctx.String("cert"))
			if err != nil {
				return err
			}
			revoked, err := pki.CertificateRevoked(certs[0], ctx.String("crl"))
			if err != nil {
				return err
			}
			data, err := pki.MarshalJSON(map[string]any{"revoked": revoked, "serial": certs[0].SerialNumber.String()})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(ctx.App.Writer, string(data))
			return err
		},
	}
}

func genCRLCommand() *cli.Command {
	return &cli.Command{
		Name:  "gen-crl",
		Usage: "generate a CRL offline",
		Flags: []cli.Flag{
			requiredStringFlag("ca-cert"),
			requiredStringFlag("ca-key"),
			requiredStringFlag("out"),
			&cli.StringSliceFlag{Name: "serial", Usage: "revoked certificate serials in base10"},
			&cli.DurationFlag{Name: "next-update", Value: 7 * 24 * time.Hour, Usage: "next update interval"},
		},
		Action: func(ctx *cli.Context) error {
			nextUpdate := time.Now().UTC().Add(ctx.Duration("next-update"))
			return pki.GenerateCRL(ctx.String("ca-cert"), ctx.String("ca-key"), ctx.String("out"), ctx.StringSlice("serial"), nextUpdate)
		},
	}
}

func requiredStringFlag(name string) cli.Flag {
	return &cli.StringFlag{Name: name, Required: true}
}

func requiredStringSliceFlag(name string) cli.Flag {
	return &cli.StringSliceFlag{Name: name, Required: true}
}

func writeOrStdout(path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		_, err := fmt.Fprint(os.Stdout, string(data))
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// parseRoles splits a comma-separated roles string into a slice,
// filtering out empty entries.  Returns nil when s is blank.
func parseRoles(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
