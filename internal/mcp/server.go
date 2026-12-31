package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
)

// Server implements the stateless MCP 2026-07-28 JSON-RPC request processor.
// It is shared cleanly by both the HTTP and stdio transports.
type Server struct {
	allowLocalFiles bool
	tools           []Tool
	toolsJSON       json.RawMessage
	handlers        map[string]toolFunc
}

// NewServer constructs a stateless MCP Server.
// allowLocalFiles must be false for HTTP/remote deployments and true only for local stdio.
func NewServer(allowLocalFiles bool) *Server {
	tools := buildToolCatalog(allowLocalFiles)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(tools)
	return &Server{
		allowLocalFiles: allowLocalFiles,
		tools:           tools,
		toolsJSON:       json.RawMessage(bytes.TrimSpace(buf.Bytes())),
		handlers:        buildToolHandlers(),
	}
}

// Tools returns the server's tool catalog.
func (s *Server) Tools() []Tool {
	return s.tools
}

// Process handles a single JSON-RPC 2.0 request.
// Returns (nil, nil) for notifications (no response required).
// Returns (nil, ErrUnauthorized) if iDempiere REST returned HTTP 401.
func (s *Server) Process(ctx context.Context, req *Request, token string, client *rest.Client) (*Response, error) {
	if req == nil || strings.TrimSpace(req.Method) == "" {
		return newError(nil, ErrInvalidRequest, "Missing required 'method' property"), nil
	}

	// Notifications do not return a JSON-RPC response.
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil, nil
	}

	switch req.Method {
	case "server/discover":
		return s.handleDiscover(req.ID), nil

	case "tools/list":
		return newSuccess(req.ID, map[string]any{
			"tools":      s.toolsJSON,
			"ttlMs":      int64(3600000),
			"cacheScope": "public",
		}), nil

	case "tools/call":
		return s.handleToolCall(ctx, req, token, client)

	case "resources/list":
		return newSuccess(req.ID, map[string]any{
			"resources":  resourceList,
			"ttlMs":      int64(3600000),
			"cacheScope": "public",
		}), nil

	case "resources/read":
		return s.handleReadResource(ctx, req, token, client)

	case "initialize":
		return newError(req.ID, ErrUnsupportedProtocolVer,
			"Legacy stateful initialize handshake is not supported; use stateless MCP protocol "+ProtocolVersion+" (server/discover)"), nil

	default:
		return newError(req.ID, ErrMethodNotFound, "Method not found: "+req.Method), nil
	}
}

func (s *Server) handleDiscover(id json.RawMessage) *Response {
	return newSuccess(id, map[string]any{
		"protocolVersion":           ProtocolVersion,
		"supportedProtocolVersions": []string{ProtocolVersion},
		"supportedVersions":         []string{ProtocolVersion},
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
			"resources": map[string]any{
				"subscribe":   false,
				"listChanged": false,
			},
		},
		"_meta": map[string]any{
			"io.modelcontextprotocol/serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
		},
		"ttlMs":      int64(3600000),
		"cacheScope": "public",
	})
}

func (s *Server) handleToolCall(ctx context.Context, req *Request, token string, client *rest.Client) (*Response, error) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if len(req.Params) > 0 {
		dec := json.NewDecoder(bytes.NewReader(req.Params))
		dec.UseNumber()
		if err := dec.Decode(&params); err != nil {
			return newError(req.ID, ErrInvalidParams, "Invalid tool call params: "+err.Error()), nil
		}
	}
	if params.Name == "" {
		return newError(req.ID, ErrInvalidParams, "Missing required 'name' parameter"), nil
	}
	handler, ok := s.handlers[params.Name]
	if !ok {
		return newError(req.ID, ErrMethodNotFound, "Tool not found: "+params.Name), nil
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}

	res, err := handler(ctx, params.Arguments, token, client, s.allowLocalFiles)
	if err != nil {
		var apiErr *rest.APIError
		if errors.As(err, &apiErr) {
			if apiErr.StatusCode == http.StatusUnauthorized {
				return nil, ErrUnauthorized
			}
			return newSuccess(req.ID, wrapToolError(fmt.Sprintf("%s API Error: %s", params.Name, apiErr.Error()))), nil
		}
		return newSuccess(req.ID, wrapToolError(fmt.Sprintf("%s Error: %s", params.Name, err.Error()))), nil
	}
	return newSuccess(req.ID, res), nil
}

func (s *Server) handleReadResource(ctx context.Context, req *Request, token string, client *rest.Client) (*Response, error) {
	var params struct {
		URI string `json:"uri"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return newError(req.ID, ErrInvalidParams, "Invalid resource params: "+err.Error()), nil
		}
	}
	if params.URI == "" {
		return newError(req.ID, ErrInvalidParams, "Missing required 'uri' parameter"), nil
	}

	res, err := readResource(ctx, params.URI, token, client)
	if err != nil {
		if errors.Is(err, ErrResourceNotFound) {
			return newError(req.ID, ErrInvalidParams, "Resource not found: "+params.URI), nil
		}
		var apiErr *rest.APIError
		if errors.As(err, &apiErr) {
			if apiErr.StatusCode == http.StatusUnauthorized {
				return nil, ErrUnauthorized
			}
			return newError(req.ID, ErrServerNotFound, apiErr.Error()), nil
		}
		return newError(req.ID, ErrServerNotFound, err.Error()), nil
	}
	return newSuccess(req.ID, res), nil
}

// ValidateHeaders checks MCP 2026-07-28 protocol version and SEP-2243 header consistency.
func ValidateHeaders(req *Request, headerVersion, headerMethod, headerName string) *Response {
	var params struct {
		Name string         `json:"name"`
		URI  string         `json:"uri"`
		Meta map[string]any `json:"_meta"`
	}
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}

	requestedVersion := strings.TrimSpace(headerVersion)
	if requestedVersion == "" && params.Meta != nil {
		if v, ok := params.Meta["io.modelcontextprotocol/protocolVersion"].(string); ok {
			requestedVersion = strings.TrimSpace(v)
		}
	}
	if requestedVersion != "" && requestedVersion != ProtocolVersion {
		return newError(req.ID, ErrUnsupportedProtocolVer,
			fmt.Sprintf("Unsupported protocol version: %s. Supported version: %s", requestedVersion, ProtocolVersion))
	}

	if hm := strings.TrimSpace(headerMethod); hm != "" && hm != req.Method {
		return newError(req.ID, ErrHeaderMismatch,
			fmt.Sprintf("Header mismatch: %s header '%s' does not match request method '%s'", HeaderMethod, hm, req.Method))
	}

	if hn := strings.TrimSpace(headerName); hn != "" {
		targetName := params.Name
		if targetName == "" {
			targetName = params.URI
		}
		if targetName != "" && hn != targetName {
			return newError(req.ID, ErrHeaderMismatch,
				fmt.Sprintf("Header mismatch: %s header '%s' does not match request target name '%s'", HeaderName, hn, targetName))
		}
	}
	return nil
}
