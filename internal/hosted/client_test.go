package hosted

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func field(tag protowire.Number, value string) string {
	return string(protowire.AppendString(protowire.AppendTag(nil, tag, protowire.BytesType), value))
}

func TestManagedTransport(t *testing.T) {
	const repo = "owner/app"
	const diff = "synthetic"
	c := Client{repo: repo, session: session{Token: "access", Organization: "org", Workspace: "ws"}}
	var broken bool
	c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer access" || req.Header.Get("Connect-Protocol-Version") != "1" || req.Header.Get("Content-Type") != "application/proto" || req.Header.Get("X-Organization-Id") != "org" {
			t.Fatal("missing scoped binary Connect credentials")
		}
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		m, err := decode(raw)
		if err != nil || m.first(1) != "org" || m.first(2) != "ws" || m.first(3) != repo {
			t.Fatal("incorrect tenant or repository")
		}
		var body string
		switch req.URL.String() {
		case origin + "GetCodeGuardrails":
			if strings.Contains(string(raw), diff) {
				t.Fatal("unexpected content in policy read")
			}
			policy := field(1, repo) + "\x10\x01" + field(3, "block") + field(4, "no-secret-literals")
			if !broken {
				policy += "\x30\x01"
			}
			body = field(1, policy)
		case origin + "EvaluateCodeGuardrailDiff":
			if m.first(4) == "" || m.first(5) != diff {
				t.Fatal("missing key or diff")
			}
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(diff)))
			if broken {
				digest = "wrong"
			}
			body = field(1, "id") + field(2, "evaluate") + field(3, repo) + "\x20\x01" + field(5, "block") + field(6, "no-secret-literals") + field(9, "block") + field(10, digest)
		default:
			t.Fatal("unexpected destination")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/proto"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	r, err := c.Rules(t.Context())
	if err != nil || r.Version != 1 || len(r.Rules) != 1 {
		t.Fatalf("rules: %v, %v", r, err)
	}
	r, err = c.Check(t.Context(), diff)
	if err != nil || r.Decision != "block" {
		t.Fatalf("decision: %v, %v", r, err)
	}
	broken = true
	if _, err = c.Rules(t.Context()); err == nil {
		t.Fatal("missing grant accepted")
	}
	if _, err = c.Check(t.Context(), diff); err == nil {
		t.Fatal("wrong digest accepted")
	}
	if _, err = decode([]byte{0x0a, 0xff}); err == nil {
		t.Fatal("truncated data accepted")
	}
}

func TestExplicitStandalone(t *testing.T) {
	t.Setenv("CODE_GUARDRAILS_SERVER_URL", "http://127.0.0.1:8787")
	if Default() {
		t.Fatal("standalone configuration ignored")
	}
}

func TestNoRedirect(t *testing.T) {
	c := Client{repo: "a/b"}
	calls := 0
	c.transport = roundTrip(func(_ *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": []string{"https://other.example/"}}, Body: http.NoBody}, nil
	})
	if _, err := c.Check(t.Context(), "sample"); err == nil || calls != 1 {
		t.Fatal("unexpected redirect")
	}
}
