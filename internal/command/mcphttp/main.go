package mcphttp

import (
	"log"
	"net/http"

	"github.com/haasonsaas/room/internal/auth"
	"github.com/haasonsaas/room/internal/config"
	roommcp "github.com/haasonsaas/room/internal/mcp"
)

func Main() {
	cfg := config.Load()
	if err := cfg.ValidateServerAt(cfg.MCPAddr); err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}
	if err := cfg.ValidateClient(); err != nil {
		log.Fatalf("invalid upstream configuration: %v", err)
	}
	if err := cfg.ValidateMCPServer(); err != nil {
		log.Fatalf("invalid MCP deadline configuration: %v", err)
	}
	mux := http.NewServeMux()
	var handler http.Handler
	if cfg.AuthDisabled {
		handler = roommcp.NewHandlerWithControlPlaneURLAndTimeout(cfg.ServerURL, cfg.ControlPlaneURL, cfg.ClientTimeout)
	} else {
		var authenticator auth.Authenticator
		var loadErr error
		if cfg.Deixic {
			authenticator, loadErr = auth.NewDeixic(cfg.CredentialFile)
		} else {
			authenticator, loadErr = auth.NewFileAuthenticator(cfg.CredentialFile)
		}
		if loadErr != nil {
			log.Fatalf("load credential authenticator: %v", loadErr)
		}
		handler = roommcp.NewAuthenticatedHandlerWithControlPlaneURLAndTimeout(cfg.ServerURL, cfg.ControlPlaneURL, authenticator, cfg.ClientTimeout)
	}
	mux.Handle("/mcp", handler)
	httpServer := &http.Server{Addr: cfg.MCPAddr, Handler: mux, ReadHeaderTimeout: cfg.ReadTimeout, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout}
	log.Printf("code-guardrails-mcp-http listening on %s and forwarding to %s", cfg.MCPAddr, cfg.ServerURL)
	if cfg.TLSCertFile != "" {
		err := httpServer.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Fatal(err)
		}
	} else {
		err := httpServer.ListenAndServe()
		if err != nil {
			log.Fatal(err)
		}
	}
}
