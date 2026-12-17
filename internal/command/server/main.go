package server

import (
	"fmt"
	"log"
	"net/http"
	"os"

	roomv1 "github.com/haasonsaas/room/gen/go/room/v1"
	"github.com/haasonsaas/room/internal/analyzer"
	"github.com/haasonsaas/room/internal/app"
	"github.com/haasonsaas/room/internal/auth"
	"github.com/haasonsaas/room/internal/config"
	"github.com/haasonsaas/room/internal/server"
	"github.com/haasonsaas/room/internal/store"
)

func Main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	cfg := config.Load()
	if err := cfg.ValidateServer(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if err := cfg.ValidateAnalyzer(); err != nil {
		return fmt.Errorf("invalid analyzer configuration: %w", err)
	}
	if err := cfg.ValidateDaemon(); err != nil {
		return fmt.Errorf("invalid daemon configuration: %w", err)
	}
	var platform *auth.Deixic
	if cfg.Deixic {
		var err error
		platform, err = auth.NewDeixic(cfg.CredentialFile)
		if err != nil {
			return fmt.Errorf("load Deixic bindings: %w", err)
		}
		cfg.DataFile = platform.StorePath(cfg.DataFile)
	}
	ruleStore, err := store.Open(cfg.DataFile)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = ruleStore.Close() }()
	appOptions := []app.Option{app.WithAuditOnly(cfg.AuditOnly)}
	if cfg.AnalyzerExecutable != "" {
		coveredSignals, parseErr := parseSignals(cfg.AnalyzerSignals)
		if parseErr != nil {
			return fmt.Errorf("configure analyzer coverage: %w", parseErr)
		}
		var analyzerConfig []byte
		if cfg.AnalyzerConfigFile != "" {
			analyzerConfig, err = os.ReadFile(cfg.AnalyzerConfigFile)
			if err != nil {
				return fmt.Errorf("read analyzer config: %w", err)
			}
		}
		var analyzerTool []byte
		if cfg.AnalyzerToolFile != "" {
			analyzerTool, err = os.ReadFile(cfg.AnalyzerToolFile)
			if err != nil {
				return fmt.Errorf("read analyzer tool: %w", err)
			}
		}
		provider, buildErr := analyzer.NewExternal(analyzer.Config{
			ID: cfg.AnalyzerID, Version: cfg.AnalyzerVersion, Executable: cfg.AnalyzerExecutable,
			Args: cfg.AnalyzerArgs, Config: analyzerConfig, Tool: analyzerTool, CoveredSignals: coveredSignals, Timeout: cfg.AnalyzerTimeout,
		})
		if buildErr != nil {
			return fmt.Errorf("configure analyzer: %w", buildErr)
		}
		appOptions = append(appOptions, app.WithAnalyzer(provider))
	}
	svc := app.New(ruleStore, appOptions...)
	serverOptions := []server.Option{server.WithMaxBodyBytes(cfg.MaxBodyBytes)}
	switch {
	case cfg.AuthDisabled:
		serverOptions = append(serverOptions, server.WithLocalAuth())
	case platform != nil:
		serverOptions = append(serverOptions, server.WithAuthenticator(platform))
	default:
		authenticator, loadErr := auth.NewFileAuthenticator(cfg.CredentialFile)
		if loadErr != nil {
			return fmt.Errorf("load credential registry: %w", loadErr)
		}
		serverOptions = append(serverOptions, server.WithAuthenticator(authenticator))
	}
	httpServer := &http.Server{
		Addr: cfg.Addr, Handler: server.New(svc, serverOptions...),
		ReadHeaderTimeout: cfg.ReadTimeout, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout,
	}
	log.Printf("code-guardrails-server listening on %s", cfg.Addr)
	if cfg.TLSCertFile != "" {
		err = httpServer.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
	} else {
		err = httpServer.ListenAndServe()
	}
	return err
}

func parseSignals(names []string) ([]roomv1.SignalKind, error) {
	values := make([]roomv1.SignalKind, 0, len(names))
	seen := make(map[roomv1.SignalKind]struct{}, len(names))
	for _, name := range names {
		number, ok := roomv1.SignalKind_value[name]
		kind := roomv1.SignalKind(number)
		if !ok || kind == roomv1.SignalKind_SIGNAL_KIND_UNSPECIFIED {
			return nil, fmt.Errorf("unknown signal %q", name)
		}
		if _, duplicate := seen[kind]; duplicate {
			return nil, fmt.Errorf("duplicate signal %q", name)
		}
		seen[kind] = struct{}{}
		values = append(values, kind)
	}
	return values, nil
}
