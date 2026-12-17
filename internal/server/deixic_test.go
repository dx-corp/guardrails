package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	public "github.com/dx-corp/deixic-go/deixicpublic/v1"
	sdk "github.com/dx-corp/deixic-go/deixicpublic/v1/deixicpublicv1connect"
	roomv1 "github.com/haasonsaas/room/gen/go/room/v1"
	"github.com/haasonsaas/room/gen/go/room/v1/roomv1connect"
	"github.com/haasonsaas/room/internal/agentclient"
	"github.com/haasonsaas/room/internal/app"
	"github.com/haasonsaas/room/internal/auth"
	"github.com/haasonsaas/room/internal/store"
)

// Exercise both real Connect clients and handlers. Only the Deixic origin
// is redirected to the test authority, without changing production URLs.
type platformTransport struct {
	http.RoundTripper
	origin *httptest.Server
}

func (tr platformTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "app.deixic.com" {
		return tr.RoundTripper.RoundTrip(r)
	}
	request := r.Clone(r.Context())
	request.URL.Host = tr.origin.Listener.Addr().String()
	request.URL.Scheme = "http"
	return tr.RoundTripper.RoundTrip(request)
}

func TestDeixicWorkspace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.json")
	const grants = `{"organization_id":"team","workspace_id":"dev","grants":[
 {"subject":"user:a","role":"agent","repository":"org/project","agent_id":"codex"},
 {"subject":"user:b","role":"admin","human_operator":true}]}`
	if err := os.WriteFile(path, []byte(grants), 0600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var revoked, crossScope atomic.Bool
	mux.HandleFunc("POST /identity/v1/tokens/introspect", func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		subject, role, workspace := "user:a", "viewer", "dev"
		switch token {
		case "Bearer admin":
			subject, role = "user:b", "admin"
		case "Bearer demoted":
			subject = "user:b"
		case "Bearer other":
			workspace = "unrelated"
		case "Bearer valid":
		default:
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"active": !revoked.Load(), "exp": time.Now().Add(time.Hour).Unix(), "subject": subject, "workspace_role": role, "token_type": "access", "organization_id": "team", "workspace_id": workspace, "organization_access_state": "approved", "session_id": "s", "scopes": []string{"console:read", "console:write"}, "identity_context": map[string]any{"schema_version": "identity.context.v1", "tenant": map[string]string{"membership_state": "active"}}}); err != nil {
			t.Error(err)
		}
	})
	route := sdk.DeixicPublicServiceGetClientSetupProcedure
	mux.Handle(route, connect.NewUnaryHandler(route, func(_ context.Context, r *connect.Request[public.GetClientSetupRequest]) (*connect.Response[public.GetClientSetupResponse], error) {
		scope := r.Msg.GetScope()
		if r.Header().Get("Authorization") == "" || scope.GetOrganizationId() != "team" || scope.GetWorkspaceId() != "dev" {
			t.Error("wrong scope or missing bearer")
		}
		if crossScope.Load() {
			scope.WorkspaceId = "other"
		}
		return connect.NewResponse(&public.GetClientSetupResponse{Scope: scope, Version: 9, Rules: []*public.ClientRule{{Id: "guide", Title: "Review", BodyMarkdown: "Run checks"}}}), nil
	}))
	platform := httptest.NewServer(mux)
	defer platform.Close()
	d, err := auth.NewDeixicWithTransport(path, platformTransport{http.DefaultTransport, platform})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(d.StorePath(filepath.Join(dir, "db")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	server := httptest.NewServer(New(app.New(st), WithAuthenticator(d)))
	defer server.Close()
	client := agentclient.NewAuthenticated(server.URL, filepath.Join(dir, "cache"), "valid")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rules, err := client.ActiveRuleset(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	guide := rules.GetManagedGuidance()
	if guide.GetVersion() != 9 || guide.GetWorkspaceId() != "dev" || len(guide.GetRules()) != 1 || guide.Rules[0].BodyMarkdown != "Run checks" || rules.GetAuthorizedScope().GetRepository() != "org/project" || client.CachePath() != "" {
		t.Fatalf("unexpected platform view %v", guide)
	}
	admin := func(token string) error {
		_, err := roomv1connect.NewRuleAdminServiceClient(auth.NewHTTPClient(token), server.URL).ListRules(ctx, connect.NewRequest(&roomv1.ListRulesRequest{}))
		return err
	}
	if err := admin("admin"); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"valid", "demoted", "other", "unknown"} {
		if admin(token) == nil {
			t.Fatalf("%s gained admin", token)
		}
	}
	if _, err := d.Authenticate("other"); err == nil {
		t.Fatal("cross-workspace bearer accepted")
	}
	crossScope.Store(true)
	if _, err := client.ActiveRuleset(ctx, nil); err == nil {
		t.Fatal("cross-workspace setup accepted")
	}
	crossScope.Store(false)
	stream, err := roomv1connect.NewAgentRulesServiceClient(auth.NewHTTPClient("valid"), server.URL).WatchRuleset(ctx, connect.NewRequest(&roomv1.WatchRulesetRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()
	if !stream.Receive() {
		t.Fatal(stream.Err())
	}
	revoked.Store(true)
	if stream.Receive() || connect.CodeOf(stream.Err()) != connect.CodeUnauthenticated {
		t.Fatalf("watch after revocation: %v", stream.Err())
	}
	if _, err := client.ActiveRuleset(ctx, nil); err == nil {
		t.Fatal("cached rules after revocation")
	}
	revoked.Store(false)
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ActiveRuleset(ctx, nil); err == nil {
		t.Fatal("stale local grants")
	}
}
