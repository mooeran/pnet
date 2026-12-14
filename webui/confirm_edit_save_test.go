package webui

import (
	"os/exec"
	"testing"
)

func TestConfirmEditNodePartialSaveExecutesSaveHandler(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	cmd := exec.Command("node", "testdata/confirm_edit_node_test.mjs")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confirm_edit_node_test.mjs: %v\n%s", err, out)
	}
	if string(out) != "ok\n" {
		t.Fatalf("unexpected output: %q", out)
	}
}
