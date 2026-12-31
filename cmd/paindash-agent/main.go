// Command paindash-agent gives the fix tasks of paindash to coding agents.
//
//	paindash-agent login <url>   allow this computer to read paindash, in the browser
//	paindash-agent mcp           serve the tasks over MCP, on stdin and stdout
//	paindash-agent api <path>    print the JSON of a GET on /api/v1, for scripts,
//	                             its texts reduced to words unless --raw comes first
//	paindash-agent version
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/n0cl0ud/paindash/internal/agent"
)

var version string // set by contribs/build-agent

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "paindash-agent:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if version == "" { // go install
		if info, ok := debug.ReadBuildInfo(); ok {
			version = cmp.Or(info.Main.Version, "(devel)")
		}
	}
	switch {
	case len(args) == 2 && args[0] == "login":
		return agent.Login(ctx, args[1], os.Stderr, agent.OpenBrowser)
	case len(args) == 1 && args[0] == "mcp":
		return agent.NewServer(version).Run(ctx, &mcp.StdioTransport{})
	case len(args) == 2 && args[0] == "api", len(args) == 3 && args[0] == "api" && args[1] == "--raw":
		err := agent.API(ctx, args[len(args)-1], len(args) == 3, os.Stdout)
		if errors.Is(err, context.Canceled) {
			return errors.New("interrupted") // not in silence: a script would take nothing for an answer
		}
		return err
	case len(args) == 1 && args[0] == "version":
		fmt.Println(version)
		return nil
	}
	return errors.New("usage: paindash-agent login <url> | mcp | api [--raw] <path> | version")
}
