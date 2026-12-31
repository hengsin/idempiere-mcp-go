package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
	"github.com/hengsin/idempiere-mcp-go/internal/mcp"
	"github.com/hengsin/idempiere-mcp-go/internal/oauth"
	"github.com/hengsin/idempiere-mcp-go/internal/rest"
	"github.com/hengsin/idempiere-mcp-go/internal/store"
	"github.com/hengsin/idempiere-mcp-go/internal/target"
)

func main() {
	transportFlag := flag.String("transport", "", "Transport mode: http or stdio (overrides MCP_TRANSPORT)")
	flag.Parse()

	// Always log to stderr so stdout stays strictly clean for stdio JSON-RPC transport.
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*transportFlag)
	if err != nil {
		logger.Error("configuration error", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	resolver := target.NewResolver(cfg)

	if cfg.Transport == config.TransportStdio {
		res, err := resolver.ResolveSingle()
		if err != nil {
			logger.Error("failed to resolve stdio target", "err", err)
			os.Exit(1)
		}
		if cfg.RestToken == "" {
			logger.Warn("IDEMPIERE_REST_TOKEN is not set; protected tool and resource calls will fail with 401")
		}
		srv := mcp.NewServer(true) // Allow local file paths only in local stdio mode
		client := rest.NewClient(res.BaseURL, resolver.HTTPClient(res))
		logger.Info("starting idempiere-mcp-go in stdio mode", "protocol", mcp.ProtocolVersion, "target", res.BaseURL)
		if err := mcp.RunStdio(ctx, srv, client, cfg.RestToken, os.Stdin, os.Stdout, logger); err != nil && ctx.Err() == nil {
			logger.Error("stdio server exited with error", "err", err)
			os.Exit(1)
		}
		return
	}

	// HTTP / Cloud Run mode
	if cfg.PublicURL == "" {
		logger.Warn("MCP_PUBLIC_URL is not set; OAuth discovery URLs will be derived from request Host headers (set MCP_PUBLIC_URL in production)")
	}
	if cfg.OAuthSecretEphemeral {
		logger.Warn("MCP_OAUTH_SECRET not set; using ephemeral secret (dynamic clients and refresh tokens will reset on restart)")
	}
	if cfg.AllowDynamicTarget && cfg.AllowInsecureDynamicHTTP {
		logger.Warn("MCP_ALLOW_INSECURE_DYNAMIC_HTTP=true; dynamic SSRF private-IP/HTTPS guards are disabled (use only for local development)")
	}

	crypto, err := oauth.NewCrypto(cfg.OAuthSecret, cfg.AllowedRedirectSchemes)
	if err != nil {
		logger.Error("failed to initialize OAuth crypto", "err", err)
		os.Exit(1)
	}

	var st store.StateStore
	switch cfg.StateStore {
	case config.StateStoreFirestore:
		st = store.NewFirestoreStore(cfg.FirestoreProjectID, cfg.FirestoreDatabaseID, cfg.FirestoreCollection)
		logger.Info("using Firestore state store", "project", cfg.FirestoreProjectID, "database", cfg.FirestoreDatabaseID, "collection", cfg.FirestoreCollection)
	default:
		st = store.NewMemoryStore()
		logger.Info("using in-memory state store (single-instance)")
	}

	oauthHandler := oauth.NewHandler(cfg, resolver, st, crypto, logger)
	mcpSrv := mcp.NewServer(false) // Never allow local file paths in HTTP mode
	httpHandler := mcp.NewHTTPHandler(cfg, resolver, mcpSrv, oauthHandler, crypto, logger)

	writeTimeout := cfg.HTTPTimeout + 15*time.Second
	if writeTimeout < 60*time.Second {
		writeTimeout = 60 * time.Second
	}

	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           httpHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting idempiere-mcp-go HTTP server",
			"addr", httpServer.Addr,
			"protocol", mcp.ProtocolVersion,
			"mode", resolver.Mode(),
			"allowDynamicTarget", resolver.AllowDynamic(),
			"tools", len(mcpSrv.Tools()),
		)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		logger.Error("HTTP server failed", "err", err)
		os.Exit(1)
	case <-ctx.Done():
		logger.Info("shutting down HTTP server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
		}
	}
}
