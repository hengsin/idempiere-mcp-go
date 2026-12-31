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

type stdioLine struct {
	text string
	err  error
	eof  bool
}

// RunStdio runs the stateless MCP server over line-delimited JSON-RPC on stdin/stdout.
// All diagnostics must be written to logger (configured to stderr), never stdout.
func RunStdio(ctx context.Context, srv *Server, client *rest.Client, token string, in io.Reader, out io.Writer, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	lines := make(chan stdioLine)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(in)
		// Support large base64 payloads / schemas up to 16 MiB per JSON-RPC message.
		scanner.Buffer(make([]byte, 64<<10), 16<<20)
		for scanner.Scan() {
			select {
			case lines <- stdioLine{text: scanner.Text()}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case lines <- stdioLine{err: err}:
			case <-ctx.Done():
			}
			return
		}
		select {
		case lines <- stdioLine{eof: true}:
		case <-ctx.Done():
		}
	}()

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-lines:
			if !ok || item.eof {
				return nil
			}
			if item.err != nil {
				return fmt.Errorf("read stdin: %w", item.err)
			}
			line := strings.TrimSpace(item.text)
			if line == "" {
				continue
			}

			req, parseErrResp := parseJSONRPCRequest([]byte(line))
			if parseErrResp != nil {
				if writeErr := enc.Encode(parseErrResp); writeErr != nil {
					return fmt.Errorf("write parse error: %w", writeErr)
				}
				continue
			}

			resp, err := srv.Process(ctx, req, token, client)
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
	}
}
