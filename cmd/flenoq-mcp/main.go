package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/Flenoq/flenoq-server/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	cfg := client.Env()
	if cfg.URL == "" || cfg.Tenant == "" || cfg.Workspace == "" || cfg.Token == "" {
		fmt.Fprintln(os.Stderr, "FLENOQ_API_URL, FLENOQ_TENANT_ID, FLENOQ_WORKSPACE_ID and FLENOQ_API_KEY are required")
		os.Exit(2)
	}
	c, err := client.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := mcpserver.NewWithConfig(c, os.Getenv("FLENOQ_MCP_ALLOW_SEND") == "true", os.Getenv("FLENOQ_MCP_ALLOW_CONFIG") == "true")
	if err = server.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "MCP transport failed")
		os.Exit(1)
	}
}
