package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const runMainEnv = "SPIDERCOB_TEST_RUN_MAIN"

// TestMain lets runCLI re-execute this test binary as the spidercob CLI.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	var exitErr *exec.ExitError
	if err := cmd.Wait(); err != nil && !errors.As(err, &exitErr) {
		t.Fatal(err)
	}
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

func TestHelpListsCommandsServeAndVersion(t *testing.T) {
	for _, arg := range []string{"-h", "-help", "--help"} {
		stdout, stderr, code := runCLI(t, arg)
		if code != 0 || stderr != "" {
			t.Fatalf("%s: exit=%d stderr=%q", arg, code, stderr)
		}
		for _, want := range []string{"spidercob [-config path]", "(default)", "spidercob -version", "  connect ", "  probe ", "-config string"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: help missing %q:\n%s", arg, want, stdout)
			}
		}
	}
}

func TestUnknownCommandFailsBeforeStartup(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Held open: an attempt to serve would fail with exit 1, not 2.
	defer func() { _ = l.Close() }()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gateway.db")
	cfg, err := json.Marshal(map[string]any{
		"listen":        l.Addr().String(),
		"issuer":        "http://" + l.Addr().String(),
		"store_db_path": dbPath,
		"nodes":         []map[string]string{{"name": "n", "upstream_url": "http://127.0.0.1:1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.json")

	for _, tc := range []struct {
		args    []string
		unknown string
	}{
		{[]string{"-config", cfgPath, "not-a-command"}, "not-a-command"},
		{[]string{"-config", missing, "not-a-command"}, "not-a-command"},
		{[]string{"not-a-command"}, "not-a-command"},
		{[]string{"not-a-command", "-config", cfgPath}, "not-a-command"},
		{[]string{"-config", cfgPath, "connect"}, "connect"},
		{[]string{"-version", "not-a-command"}, "not-a-command"},
		{[]string{""}, ""},
	} {
		stdout, stderr, code := runCLI(t, tc.args...)
		if code != 2 || stdout != "" {
			t.Errorf("%q: exit=%d stdout=%q stderr=%q, want exit 2 and empty stdout", tc.args, code, stdout, stderr)
		}
		if !strings.Contains(stderr, `unknown command "`+tc.unknown+`"`) || !strings.Contains(stderr, "Usage of ") {
			t.Errorf("%q: stderr missing usage error:\n%s", tc.args, stderr)
		}
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("store was opened: stat %s: %v", dbPath, err)
	}
}

func TestVersionAndDefaultServeStillDispatch(t *testing.T) {
	stdout, _, code := runCLI(t, "-version")
	if code != 0 || !strings.HasPrefix(stdout, "spidercob dev ") {
		t.Errorf("-version: exit=%d stdout=%q", code, stdout)
	}

	stdout, _, code = runCLI(t, "-config", filepath.Join(t.TempDir(), "missing.json"))
	if code != 1 || !strings.Contains(stdout, "failed to load config") {
		t.Errorf("serve with missing config: exit=%d stdout=%q", code, stdout)
	}
}
