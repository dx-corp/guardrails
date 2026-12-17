package hosted

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type diffArgs struct {
	Diff string `json:"diff" jsonschema:"Git unified diff to send to Deixic for this repository (maximum 512 KiB)"`
}

func Serve(ctx context.Context) error {
	server := mcp.NewServer(&mcp.Implementation{Name: "code-guardrails", Version: "1"}, &mcp.ServerOptions{Instructions: "Read guardrails_get_rules before editing. Send the git diff to guardrails_check_diff after editing. A block or indeterminate result requires changes."})
	mcp.AddTool(server, &mcp.Tool{Name: "guardrails_get_rules", Description: "Read the current Deixic repository policy."}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, Result, error) {
		c, err := Open(ctx)
		if err != nil {
			return nil, Result{}, err
		}
		r, err := c.Rules(ctx)
		return nil, r, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "guardrails_check_diff", Description: "Send a unified diff to Deixic Code Guardrails for a policy decision."}, func(ctx context.Context, _ *mcp.CallToolRequest, args diffArgs) (*mcp.CallToolResult, Result, error) {
		c, err := Open(ctx)
		if err != nil {
			return nil, Result{}, err
		}
		if _, err = c.Rules(ctx); err != nil {
			return nil, Result{}, err
		}
		r, err := c.Check(ctx, args.Diff)
		return nil, r, err
	})
	return server.Run(ctx, &mcp.StdioTransport{})
}
