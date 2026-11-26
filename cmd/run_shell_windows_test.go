//go:build windows

package cmd

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On Windows the shell resolver never attests a system-owned rm, so the
// mutation is refused before any approval card; the file stays.
func TestRunCommandShellMutationRefusedOnWindows(t *testing.T) {
	chat := &fakeChat{}
	srv := httptest.NewServer(chat)
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	victim := filepath.Join(work, "keep.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	var told string
	chat.replies = []func(map[string]any) string{
		func(map[string]any) string { return sseToolCall("call_1", "shell", `{"command":"rm keep.txt"}`) },
		func(body map[string]any) string { told = lastToolContent(body); return sseText("ok\n") },
	}
	code, stdout, stderr := runWithStdin(t, "", "run", "--workdir", work, "delete keep.txt")
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("file removed: %v", err)
	}
	if !strings.Contains(told, "status=refused") || strings.Contains(stderr, "Skipped.") {
		t.Fatalf("stderr: %s\nmodel told: %s", stderr, told)
	}
}
