// Package hosted is the repository-scoped client for Code Guardrails in the managed Deixic API.
package hosted

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/haasonsaas/room/internal/settings"
)

const origin = "https://app.deixic.com/deixic.v1.DeixicService/"
const MaxDiff = 512 << 10

// Existing standalone configurations never silently upload source.
func Default() bool {
	for _, name := range []string{"SERVER_URL", "AUTH_MODE", "TOKEN_FILE", "CONTROL_PLANE_URL", "CREDENTIAL_FILE", "TOKEN"} {
		if _, present := settings.Lookup(name); present {
			return false
		}
	}
	return true
}

var name = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,100}/[a-zA-Z0-9_.-]{1,100}$`)

func repository(ctx context.Context) (string, error) {
	repo := settings.Get("REPOSITORY")
	if repo == "" {
		raw, err := exec.CommandContext(ctx, "git", "remote", "get-url", "origin").Output()
		if err == nil {
			for _, prefix := range []string{"https://github.com/", "git@github.com:", "ssh://git@github.com/"} {
				if rest, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), prefix); ok {
					repo = strings.TrimSuffix(rest, ".git")
					break
				}
			}
		}
	}
	if !name.MatchString(repo) {
		return "", errors.New("set CODE_GUARDRAILS_REPOSITORY=owner/name or use a GitHub origin")
	}
	return strings.ToLower(repo), nil
}

type session struct {
	Token        string `json:"token"`
	Organization string `json:"organization_id"`
	Workspace    string `json:"workspace_id"`
	Expires      int64  `json:"expires_at"`
}

func credential(ctx context.Context) (session, error) {
	// Re-read the access-only session on each call, including long-lived stdio.
	for _, op := range []string{"hosted-computer-smoke-credential", "hosted-orb-smoke-credential"} {
		data, err := exec.CommandContext(ctx, "deixic-code", "evalops", op, "--json").Output()
		var s session
		if err == nil && json.Unmarshal(data, &s) == nil && s.Token != "" && s.Organization != "" && s.Workspace != "" && s.Expires > time.Now().UnixMilli() {
			return s, nil
		}
	}
	return session{}, errors.New("no active workspace session, run code-guardrails login with Deixic Code installed")
}

type Client struct {
	session   session
	repo      string
	transport http.RoundTripper
}

func Open(ctx context.Context) (*Client, error) {
	repo, err := repository(ctx)
	if err != nil {
		return nil, err
	}
	s, err := credential(ctx)
	if err != nil {
		return nil, err
	}
	return &Client{session: s, repo: repo}, nil
}

func (c *Client) call(ctx context.Context, method string, fields ...string) ([]byte, error) {
	var body []byte
	for n, s := range append([]string{c.session.Organization, c.session.Workspace, c.repo}, fields...) {
		body = protowire.AppendString(protowire.AppendTag(body, protowire.Number(n+1), protowire.BytesType), s)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+method, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Organization-Id", c.session.Organization)
	req.Header.Set("Content-Type", "application/proto")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("Authorization", "Bearer "+c.session.Token)
	req.Header.Set("Cache-Control", "no-store")
	client := http.Client{Timeout: 20 * time.Second, Transport: c.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact code guardrails: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hosted code guardrails %s failed (HTTP %d), check your session and repository grant", method, res.StatusCode)
	}
	if strings.Split(res.Header.Get("Content-Type"), ";")[0] != "application/proto" {
		return nil, errors.New("unexpected code guardrails response type")
	}
	const maxResponse = 2 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return nil, errors.New("invalid code guardrails response size")
	}
	return b, nil
}

type Result struct {
	Repository string   `json:"repository"`
	Version    uint64   `json:"version"`
	Mode       string   `json:"mode"`
	Rules      []string `json:"rule_ids"`
	Event      string   `json:"event_id,omitempty"`
	Decision   string   `json:"decision,omitempty"`
	Digest     string   `json:"input_sha256,omitempty"`
}

func (c *Client) Rules(ctx context.Context) (Result, error) {
	data, err := c.call(ctx, "GetCodeGuardrails")
	if err != nil {
		return Result{}, err
	}
	snapshot, err := decode(data)
	if err != nil || len(snapshot.bytes[1]) != 1 {
		return Result{}, errors.New("no active code guardrails policy for this repository")
	}
	policy, err := decode([]byte(snapshot.bytes[1][0]))
	if err != nil || policy.numbers[6] != 1 {
		return Result{}, errors.New("an administrator must grant this identity access to code guardrails")
	}
	r := Result{Repository: policy.first(1), Version: policy.numbers[2], Mode: policy.first(3), Rules: policy.bytes[4]}
	if !c.valid(r) || len(r.Rules) == 0 {
		return Result{}, errors.New("invalid code guardrails policy")
	}
	return r, nil
}

func (c *Client) valid(r Result) bool {
	return r.Repository == c.repo && r.Version > 0 && slices.Contains([]string{"audit", "warn", "block"}, r.Mode)
}

func (c *Client) Check(ctx context.Context, diff string) (Result, error) {
	if diff == "" || len(diff) > MaxDiff || !utf8.ValidString(diff) {
		return Result{}, errors.New("expected a UTF-8 git diff up to 512 KiB")
	}
	data, err := c.call(ctx, "EvaluateCodeGuardrailDiff", rand.Text(), diff)
	if err != nil {
		return Result{}, err
	}
	e, err := decode(data)
	if err != nil {
		return Result{}, err
	}
	r := Result{Event: e.first(1), Repository: e.first(3), Version: e.numbers[4], Mode: e.first(5), Rules: e.bytes[6], Decision: e.first(9), Digest: e.first(10)}
	if !c.valid(r) || e.first(2) != "evaluate" || r.Event == "" || r.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(diff))) || !slices.Contains([]string{"allow", "warn", "block", "indeterminate"}, r.Decision) {
		return Result{}, errors.New("invalid or unrelated code guardrails decision")
	}
	return r, nil
}

// Only the string, message and unsigned fields from console.v1 CodeGuardrailRepository,
// GetCodeGuardrailsResponse and CodeGuardrailEvent are needed in the standalone module.
type message struct {
	bytes   map[protowire.Number][]string
	numbers map[protowire.Number]uint64
}

func (m message) first(n protowire.Number) string {
	if len(m.bytes[n]) == 1 {
		return m.bytes[n][0]
	}
	return ""
}
func decode(b []byte) (message, error) {
	m := message{make(map[protowire.Number][]string), make(map[protowire.Number]uint64)}
	for len(b) > 0 {
		tag, t, n := protowire.ConsumeTag(b)
		if n < 0 {
			return message{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch t {
		case protowire.BytesType:
			var value string
			value, n = protowire.ConsumeString(b)
			m.bytes[tag] = append(m.bytes[tag], value)
		case protowire.VarintType:
			m.numbers[tag], n = protowire.ConsumeVarint(b)
		default:
			n = protowire.ConsumeFieldValue(tag, t, b)
		}
		if n < 0 {
			return message{}, protowire.ParseError(n)
		}
		b = b[n:]
	}
	return m, nil
}
