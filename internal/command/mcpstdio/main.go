package mcpstdio

import (
	"context"
	"fmt"
	"os"

	"github.com/haasonsaas/room/internal/config"
	"github.com/haasonsaas/room/internal/hosted"
	roommcp "github.com/haasonsaas/room/internal/mcp"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func Main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if hosted.Default() {
		return hosted.Serve(ctx)
	}
	cfg := config.Load()
	if err := cfg.ValidateClient(); err != nil {
		return fmt.Errorf("invalid upstream configuration: %w", err)
	}
	if err := cfg.ValidateMCPControlPlane(); err != nil {
		return fmt.Errorf("invalid MCP configuration: %w", err)
	}
	token, err := config.LoadTokenFile(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("load access token: %w", err)
	}
	server := roommcp.NewServerWithTokenAndTimeout(cfg.ServerURL, cfg.ControlPlaneURL, token, cfg.ClientTimeout)
	if err := server.Run(ctx, &mcpsdk.StdioTransport{}); err != nil {
		return fmt.Errorf("serve code guardrails MCP over stdio: %w", err)
	}
	return nil
}
