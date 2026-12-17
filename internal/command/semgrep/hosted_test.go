//go:build linux

package semgrep

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestHostedCheck(t *testing.T) {
	secret := "no-secret-literals"
	sql := "sql-must-be-parameterized"
	unsafe := "rust-unsafe-requires-safety-rationale"
	literal := "gh" + "p_" + strings.Repeat("a", 36)
	for _, tc := range []struct {
		mode, path, line, rule, want string
		matched                      bool
	}{
		{"audit", "token.py", literal, secret, "allow", true},
		{"warn", "token.py", literal, secret, "warn", true},
		{"block", "token.py", literal, secret, "block", true},
		{"block", "app.go", `db.Query("select * from records where id="+r.FormValue("id"))`, sql, "block", true},
		{"block", "app.go", `db.Query("select * from records where id=?",r.FormValue("id"))`, sql, "allow", false},
		{"block", "internal/nested/lib.rs", "unsafe { ffi() }", unsafe, "block", true},
		{"block", "lib.rs", "unsafe { ffi() }", unsafe, "block", true},
		{"block", "other.txt", "unsafe { ffi() }", unsafe, "allow", false},
		{"block", "clean.txt", "ok", secret, "allow", false},
		{"block", "truncated.txt", "ok\n+extra", secret, "indeterminate", false},
		{"block", "overlap.txt", literal + "\n@@ -1 +1 @@\n-old\n+ok", secret, "indeterminate", false},
		{"block", "later.txt", "ok\n@@ -3 +2,0 @@\n-old\n@@ -9 +8 @@\n-old\n+" + literal, secret, "block", true},
	} {
		t.Run(tc.mode+"-"+tc.path, func(t *testing.T) {
			path := tc.path
			diff := "diff --git a/" + path + " b/" + path + "\n--- a/" + path + "\n+++ b/" + path + "\n@@ -1 +1 @@\n-" + literal + "\n+" + tc.line + "\n"
			body, err := json.Marshal(hostedInput{Mode: tc.mode, Rules: []string{tc.rule}, Diff: diff})
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err := hostedCheck(bytes.NewReader(body), &buf); err != nil {
				t.Fatal(err)
			}
			matches := "[]"
			if tc.matched {
				matches = `["` + tc.rule + `"]`
			}
			if strings.TrimSpace(buf.String()) != `["`+tc.want+`",`+matches+`]` {
				t.Fatalf("unexpected decision %s", buf.String())
			}
		})
	}
}
