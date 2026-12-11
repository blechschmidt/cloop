package cmd

// `cloop egress connect` (Task 20540): a run's end of a CONNECT through the
// egress proxy, which OpenSSH runs as its ProxyCommand to reach a host the
// project bound an SSH credential to.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/egressbroker"
)

var egressConnectProxy string

var egressConnectCmd = &cobra.Command{
	Use:   "connect (<host> <port> | [user@]host[:port])",
	Short: "Connect standard input and output to a host through the egress proxy (an SSH ProxyCommand)",
	Long: `Open a connection to a host through the run's egress proxy and join it to
standard input and output.

A sandbox's OpenSSH runs it as its ProxyCommand to reach a host the project
bound an SSH credential to. The proxy's SSH relay answers as that host and logs
in with the bound credential, which never enters the sandbox; any other host the
session's egress grant names is a plain tunnel.

  Host github.com
      ProxyCommand cloop egress connect %r@%h:%p

The proxy and the session credential come from HTTPS_PROXY (or https_proxy,
HTTP_PROXY, http_proxy), as a run's environment sets them, or from --proxy.
Nothing but the connection is written to standard output.`,
	Args:         cobra.RangeArgs(1, 2),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		target, err := egressbroker.ParseConnectDestination(args)
		if err != nil {
			return fmt.Errorf("egress connect: %w", err)
		}
		proxyURL := strings.TrimSpace(egressConnectProxy)
		if proxyURL == "" {
			proxyURL = egressbroker.ProxyURLFromEnv()
		}
		if proxyURL == "" {
			return errors.New("egress connect: no egress proxy: HTTPS_PROXY is not set, and --proxy names none")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		conn, err := egressbroker.DialThrough(ctx, proxyURL, target)
		cancel()
		if err != nil {
			return fmt.Errorf("egress connect: %w", err)
		}
		if err := egressbroker.Splice(conn, os.Stdin, os.Stdout); err != nil {
			return fmt.Errorf("egress connect: %w", err)
		}
		return nil
	},
}

func init() {
	egressConnectCmd.Flags().StringVar(&egressConnectProxy, "proxy", "",
		"the egress proxy URL with the session credential, http://session:token@host:port (default: HTTPS_PROXY)")
	egressCmd.AddCommand(egressConnectCmd)
}
