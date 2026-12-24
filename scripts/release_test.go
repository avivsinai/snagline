package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseChangelogStepKeepsOlderSections(t *testing.T) {
	script, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(script), "<<'PY'\n")
	step, _, closed := strings.Cut(after, "\nPY\n")
	if !found || !closed {
		t.Fatal("release.sh has no embedded changelog step")
	}

	const (
		head  = "# Changelog\n\n## [Unreleased]\n\n"
		notes = "### Fixed\n- New fix.\n\n"
		older = "## [0.1.6] - 2026-12-12\n### Changed\n- Second.\n\n## [0.1.5] - 2026-10-25\n### Changed\n- First.\n"
	)
	directory := t.TempDir()
	changelog := filepath.Join(directory, "CHANGELOG.md")
	if err := os.WriteFile(changelog, []byte(head+notes+older), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("python3", "-", "0.1.7", "2026-12-24", "0")
	command.Dir = directory
	command.Stdin = strings.NewReader(step)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("changelog step: %v: %s", err, output)
	}

	got, err := os.ReadFile(changelog)
	if err != nil {
		t.Fatal(err)
	}
	if want := head + "## [0.1.7] - 2026-12-24\n" + notes + older; string(got) != want {
		t.Fatalf("CHANGELOG.md after release =\n%s\nwant\n%s", got, want)
	}
}
