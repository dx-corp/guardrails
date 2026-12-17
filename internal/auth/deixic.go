package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	public "github.com/dx-corp/deixic-go/deixicpublic/v1"
	sdk "github.com/dx-corp/deixic-go/deixicpublic/v1/deixicpublicv1connect"
	roomv1 "github.com/haasonsaas/room/gen/go/room/v1"
)

const platformOrigin = "https://app.deixic.com"

// A self-hosted Deixic Guardrails database belongs to one workspace. Local grants can
// narrow a live Identity decision, never authorize a bearer on their own.
type bindings struct {
	Organization string `json:"organization_id"`
	Workspace    string `json:"workspace_id"`
	Grants       []struct {
		Subject       string `json:"subject"`
		Role          Role   `json:"role"`
		HumanOperator bool   `json:"human_operator,omitempty"`
		Scope
	} `json:"grants"`
}

type Deixic struct {
	path, organization, workspace string
	client                        *http.Client
	setup                         sdk.DeixicPublicServiceClient
	storeDigest                   [sha256.Size]byte
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func NewDeixic(path string) (*Deixic, error) {
	return NewDeixicWithTransport(path, http.DefaultTransport)
}

// NewDeixicWithTransport permits testing the production wire protocol.
func NewDeixicWithTransport(path string, transport http.RoundTripper) (*Deixic, error) {
	b, err := readBindings(path)
	if err != nil {
		return nil, err
	}
	c := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: noRedirect}
	key, err := json.Marshal([]string{b.Organization, b.Workspace})
	if err != nil {
		return nil, err
	}
	return &Deixic{path: path, organization: b.Organization, workspace: b.Workspace, client: c,
		setup: sdk.NewDeixicPublicServiceClient(c, platformOrigin), storeDigest: sha256.Sum256(key)}, nil
}

// StorePath prevents a changed binding or auth mode from reusing another
// workspace's rules, credential history or audit records.
func (d *Deixic) StorePath(base string) string {
	return fmt.Sprintf("%s.deixic-%x.db", base, d.storeDigest)
}

func readBindings(path string) (bindings, error) {
	f, err := openPrivateFile(path)
	if err != nil {
		return bindings{}, err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var b bindings
	if err := dec.Decode(&b); err != nil {
		return bindings{}, err
	}
	if err := ensureJSONEOF(dec); err != nil {
		return bindings{}, err
	}
	if strings.TrimSpace(b.Organization) == "" || strings.TrimSpace(b.Workspace) == "" {
		return bindings{}, errors.New("Deixic organization and workspace required")
	}
	seen := map[string]bool{}
	for _, g := range b.Grants {
		if strings.TrimSpace(g.Subject) == "" || seen[g.Subject] {
			return bindings{}, errors.New("each grant requires a unique Identity subject")
		}
		seen[g.Subject] = true
		if _, err := b.principal(g.Subject); err != nil {
			return bindings{}, err
		}
	}
	return b, nil
}

func (b bindings) principal(subject string) (Principal, error) {
	for _, g := range b.Grants {
		if g.Subject != subject {
			continue
		}
		p := Principal{ID: subject, Role: g.Role, HumanOperator: g.HumanOperator, Scope: g.Scope}
		if p.Role == RoleAgent {
			if p.Scope.WorkspaceID != "" && p.Scope.WorkspaceID != b.Workspace {
				return Principal{}, errors.New("agent workspace mismatch")
			}
			p.Scope.WorkspaceID = b.Workspace
		}
		// Platform subjects can contain characters outside the token ID alphabet.
		// Use a stable non-secret identifier for audit and MCP session isolation.
		data, err := json.Marshal([]any{b.Organization, b.Workspace, subject, p.Role, p.Scope})
		if err != nil {
			return Principal{}, err
		}
		p.ID = fmt.Sprintf("deixic-%x", sha256.Sum256(data))
		return p, validatePrincipal(p)
	}
	return Principal{}, ErrUnauthenticated
}

type introspection struct {
	Active       bool     `json:"active"`
	Subject      string   `json:"subject"`
	TokenType    string   `json:"token_type"`
	Organization string   `json:"organization_id"`
	Workspace    string   `json:"workspace_id"`
	Access       string   `json:"organization_access_state"`
	Role         string   `json:"workspace_role"`
	Scopes       []string `json:"scopes"`
	Actors       []string `json:"actor_chain"`
	Expires      int64    `json:"exp"`
	Session      string   `json:"session_id"`
	Context      struct {
		Version string `json:"schema_version"`
		Tenant  struct {
			Membership string `json:"membership_state"`
		} `json:"tenant"`
	} `json:"identity_context"`
}

func (i introspection) allows(b bindings, p Principal) bool {
	if !i.Active || i.Expires <= time.Now().Unix() || i.Organization != b.Organization || i.Workspace != b.Workspace || i.Access != "approved" || i.Context.Version != "identity.context.v1" || !slices.Contains(i.Scopes, "console:read") {
		return false
	}
	if i.TokenType == "agent" {
		return p.Role == RoleAgent
	}
	if i.TokenType != "access" || i.Session == "" || len(i.Actors) != 0 || i.Context.Tenant.Membership != "active" {
		return false
	}
	switch p.Role {
	case RoleAgent:
		return true
	case RoleReviewer:
		return slices.Contains(i.Scopes, "console:write")
	case RoleAdmin:
		return (i.Role == "admin" || i.Role == "owner") && slices.Contains(i.Scopes, "console:write")
	}
	return false
}

func (d *Deixic) Authenticate(token string) (Principal, error) {
	return d.authenticate(context.Background(), token)
}

func (d *Deixic) authenticate(ctx context.Context, token string) (Principal, error) {
	b, err := readBindings(d.path)
	if err != nil || b.Organization != d.organization || b.Workspace != d.workspace || token == "" {
		return Principal{}, ErrUnauthenticated
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, platformOrigin+"/identity/v1/tokens/introspect", nil)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-store")
	resp, err := d.client.Do(req)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	defer func() { _ = resp.Body.Close() }()
	var i introspection
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK || dec.Decode(&i) != nil || ensureJSONEOF(dec) != nil {
		return Principal{}, ErrUnauthenticated
	}
	p, err := b.principal(i.Subject)
	if err != nil || !i.allows(b, p) {
		return Principal{}, ErrUnauthenticated
	}
	// The public service independently authorizes this exact workspace.
	setup := connect.NewRequest(&public.GetClientSetupRequest{Scope: &public.Scope{OrganizationId: d.organization, WorkspaceId: d.workspace}})
	setup.Header().Set("Authorization", "Bearer "+token)
	result, err := d.setup.GetClientSetup(ctx, setup)
	if err != nil || result.Msg.GetScope().GetOrganizationId() != d.organization || result.Msg.GetScope().GetWorkspaceId() != d.workspace || i.Expires <= time.Now().Unix() {
		return Principal{}, ErrUnauthenticated
	}
	p.Guidance = &roomv1.ManagedGuidance{OrganizationId: d.organization, WorkspaceId: d.workspace, Version: result.Msg.GetVersion()}
	for _, r := range result.Msg.GetRules() {
		p.Guidance.Rules = append(p.Guidance.Rules, &roomv1.ManagedRule{Id: r.GetId(), Title: r.GetTitle(), BodyMarkdown: r.GetBodyMarkdown(), Scope: r.GetScope().String()})
	}
	return p, nil
}
