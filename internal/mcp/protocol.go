package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
)

const (
	// ProtocolVersion is the only supported stateless MCP protocol version.
	ProtocolVersion = "2026-07-28"

	ServerName    = "iDempiere MCP Server (Go)"
	ServerVersion = "1.0.0"

	HeaderProtocolVersion = "Mcp-Protocol-Version"
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"

	// Standard JSON-RPC 2.0 and MCP error codes
	ErrParseError               = -32700
	ErrInvalidRequest           = -32600
	ErrMethodNotFound           = -32601
	ErrInvalidParams            = -32602
	ErrInternal                 = -32603
	ErrHeaderMismatch           = -32020
	ErrMissingClientCapability  = -32021
	ErrUnsupportedProtocolVer   = -32022
	ErrServerNotFound           = -32000
)

// ErrUnauthorized signals that iDempiere REST rejected the Bearer token with HTTP 401.
// The HTTP transport translates this into HTTP 401 + WWW-Authenticate header.
var ErrUnauthorized = errors.New("unauthorized: access token is invalid or expired")

// Request represents a JSON-RPC 2.0 request or notification.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response represents a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func newSuccess(id json.RawMessage, result map[string]any) *Response {
	if result != nil {
		if _, exists := result["resultType"]; !exists {
			result["resultType"] = "complete"
		}
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      normalizeID(id),
		Result:  result,
	}
}

func newError(id json.RawMessage, code int, message string) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      normalizeID(id),
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
}

func normalizeID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

// Tool describes an MCP tool definition returned by tools/list.
type Tool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema InputSchema `json:"inputSchema"`
}

// InputSchema is a JSON Schema object describing tool arguments.
type InputSchema struct {
	Type       string              `json:"type"`
	Properties map[string]Property `json:"properties"`
	Required   []string            `json:"required"`
}

// Property describes a single argument in InputSchema.
type Property struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	Format      string `json:"format,omitempty"`
}

// Resource describes an MCP resource returned by resources/list.
type Resource struct {
	URI  string `json:"uri"`
	Name string `json:"name"`
}

func parseJSONRPCRequest(raw []byte) (*Request, *Response) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, newError(nil, ErrParseError, "Parse error: empty request body")
	}
	if trimmed[0] != '{' {
		if json.Valid(trimmed) {
			return nil, newError(nil, ErrInvalidRequest, "Invalid Request: JSON-RPC payload must be a JSON object")
		}
		return nil, newError(nil, ErrParseError, "Parse error: invalid JSON")
	}
	var req Request
	if err := json.Unmarshal(trimmed, &req); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return nil, newError(nil, ErrInvalidRequest, "Invalid Request: "+err.Error())
		}
		return nil, newError(nil, ErrParseError, "Parse error: "+err.Error())
	}
	return &req, nil
}
