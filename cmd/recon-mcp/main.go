// recon-mcp est le serveur MCP (transport stdio) qui expose les modules de
// recon comme tools. Il ne contient aucune logique métier : tout est dans
// internal/ (partagé à 100% avec recon-cli), ce binaire ne fait que brancher
// internal/mcp sur un transport stdio et le laisser tourner jusqu'à
// fermeture de stdin ou SIGINT/SIGTERM.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	reconmcp "reconmcp/internal/mcp"
)

// version du serveur, annoncée au client MCP. Surchargée au build via
// -ldflags "-X main.version=...".
var version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := reconmcp.NewServer(version)
	if err := srv.Run(ctx, &sdk.StdioTransport{}); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "recon-mcp:", err)
		os.Exit(1)
	}
}
