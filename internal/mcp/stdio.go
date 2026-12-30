package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
)

// RunStdio runs the stateless MCP server over line-delimited JSON-RPC on stdin/stdout.
// All diagnostics must be written to logger (configured to stderr), never stdout.
func RunStdio(ctx context.Context, srv *Server, client *rest.Client, token string, in io.Reader, out io.Writer, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	scanner := bufio.NewScanner(in)
	// Support large base64 payloads / schemas up to 16 MiB per JSON-RPC message.
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if writeErr := enc.Encode(newError(nil, ErrParseError, "Parse error: "+err.Error())); writeErr != nil {
				return fmt.Errorf("write parse error: %w", writeErr)
			}
			continue
		}

		resp, err := srv.Process(ctx, &req, token, client)
		if err != nil {
			if errors.Is(err, ErrUnauthorized) {
				resp = newError(req.ID, ErrServerNotFound, "Unauthorized: IDEMPIERE_REST_TOKEN is missing, invalid, or expired")
			} else {
				logger.Error("stdio MCP request failed", "method", req.Method, "err", err)
				resp = newError(req.ID, ErrInternal, "Internal Error: "+err.Error())
			}
		}

		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return fmt.Errorf("write response: %w", err)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	return nil
}
