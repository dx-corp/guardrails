package cli

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWorkingTreeNamesUntrackedFilesAndIgnoresGitPreferences(t *testing.T) {
	t.Chdir(t.TempDir())
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	write("moved.txt", "one\ntwo\nthree\n")
	git("add", ".")
	git("commit", "-qm", "base")
	git("config", "diff.mnemonicPrefix", "true")
	git("config", "diff.renames", "true")
	git("mv", "moved.txt", "renamed.txt")

	diff, notice, err := workingTree(t.Context())
	if err != nil || notice != "" {
		t.Fatalf("notice = %q, error = %v", notice, err)
	}
	if text := string(diff); !strings.Contains(text, "diff --git a/renamed.txt b/renamed.txt") || strings.Contains(text, "rename from") {
		t.Fatalf("diff = %s", text)
	}

	write("new.txt", "added\n")
	diff, notice, err = workingTree(t.Context())
	if err != nil || !strings.Contains(notice, "1 untracked file(s) were not checked: new.txt.") || strings.Contains(string(diff), "new.txt") {
		t.Fatalf("notice = %q, error = %v", notice, err)
	}
	git("add", "-N", "new.txt")
	diff, notice, err = workingTree(t.Context())
	if err != nil || notice != "" || !strings.Contains(string(diff), "+added") {
		t.Fatalf("notice = %q, error = %v, diff = %s", notice, err, diff)
	}
}
