package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"

	"pnet/enroll"
	"pnet/service"
)

func TestRenameSuccessStdout(t *testing.T) {
	dir := t.TempDir()
	configPath := dir + "/pnet.yml"
	if err := os.WriteFile(configPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	service.InstallEnrollAdminIPCStub(t, configPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enroll.AdminPathPrefix+"rename-peer" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(enroll.NodeRecord{PeerName: "new-name", Status: enroll.NodeActive})
	}))

	var buf bytes.Buffer
	app := &cli.App{
		Writer:         &buf,
		ErrWriter:      io.Discard,
		Commands:       []*cli.Command{EnrollCommand()},
		ExitErrHandler: func(*cli.Context, error) {},
	}
	if err := app.Run([]string{"pnet", "enroll", "rename", "--config", configPath, "--name", "new-name", "old-name"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "renamed old-name -> new-name") {
		t.Fatalf("stdout = %q", buf.String())
	}
}
