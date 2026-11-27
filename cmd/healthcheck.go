package cmd

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func init() {
	var targetURL string
	var port string
	var timeout time.Duration

	healthcheckCmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Check local service health endpoint",
		Run: func(cmd *cobra.Command, args []string) {
			url := strings.TrimSpace(targetURL)
			if url == "" {
				p := strings.TrimSpace(port)
				if p == "" {
					p = strings.TrimSpace(os.Getenv("SERVER_HTTP_PORT"))
				}
				p = strings.TrimPrefix(p, ":")
				if idx := strings.LastIndex(p, ":"); idx >= 0 {
					p = p[idx+1:]
				}
				if p == "" {
					p = "9000"
				}
				url = fmt.Sprintf("http://127.0.0.1:%s/api/health", p)
			}

			client := &http.Client{Timeout: timeout}
			resp, err := client.Get(url)
			if err != nil {
				fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
				os.Exit(1)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				fmt.Fprintf(os.Stderr, "healthcheck returned status %d\n", resp.StatusCode)
				os.Exit(1)
			}
		},
	}

	healthcheckCmd.Flags().StringVarP(&targetURL, "url", "u", "", "healthcheck target URL (default: http://127.0.0.1:<port>/api/health)")
	healthcheckCmd.Flags().StringVarP(&port, "port", "p", "", "local HTTP port (default: 9000 or SERVER_HTTP_PORT)")
	healthcheckCmd.Flags().DurationVarP(&timeout, "timeout", "t", 3*time.Second, "HTTP request timeout")

	rootCmd.AddCommand(healthcheckCmd)
}
