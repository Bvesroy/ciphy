// Command ciphy-server is the self-hostable Ciphy server (HTTP/WebSocket
// API on SQLite). See infra/self-host.md and docs/manual/ for deployment.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Bvesroy/ciphy/internal/server"
	"github.com/Bvesroy/ciphy/internal/store"
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	os.Exit(run())
}

func run() int {
	addr := flag.String("addr", envOr("CIPHY_ADDR", ":8080"), "listen address (env CIPHY_ADDR)")
	dataDir := flag.String("data", envOr("CIPHY_DATA_DIR", "./ciphy-data"), "data directory for SQLite DB and files (env CIPHY_DATA_DIR)")
	adminUsers := flag.String("admin-users", envOr("CIPHY_ADMIN_USERS", ""), "comma-separated usernames granted admin at register (env CIPHY_ADMIN_USERS)")
	version := flag.String("version", envOr("CIPHY_VERSION", server.DefaultVersion), "version string reported by /healthz (env CIPHY_VERSION)")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o750); err != nil {
		fmt.Fprintf(os.Stderr, "ciphy-server: create data dir: %v\n", err)
		return 1
	}
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(*dataDir, "ciphy.db"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ciphy-server: open store: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	var admins []string
	if strings.TrimSpace(*adminUsers) != "" {
		for _, u := range strings.Split(*adminUsers, ",") {
			if u = strings.TrimSpace(u); u != "" {
				admins = append(admins, u)
			}
		}
	}
	srv, err := server.New(server.Config{
		Store:            st,
		Version:          *version,
		AdminUsers:       admins,
		FederationSecret: envOr("CIPHY_FEDERATION_SECRET", ""),
		FileDir:          filepath.Join(*dataDir, "files"),
		Logger:           slog.Default(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ciphy-server: init server: %v\n", err)
		return 1
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Printf("ciphy-server %s listening on %s (data: %s)\n", *version, *addr, *dataDir)
	if err := srv.ListenAndServe(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "ciphy-server: serve: %v\n", err)
		return 1
	}
	return 0
}
