package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
)

var reMultiDash = regexp.MustCompile(`-{2,}`)

// Slugify converts arbitrary iDempiere window/tab/view/process/info names to REST slugs.
func Slugify(input string) string {
	var sep strings.Builder
	for _, r := range input {
		if unicode.IsSpace(r) || (unicode.IsPunct(r) && r != '-' && r != '_') {
			sep.WriteRune('-')
		} else {
			sep.WriteRune(r)
		}
	}
	// Strip non-ASCII combining/accented marks and keep [a-zA-Z0-9_-]
	var clean strings.Builder
	for _, r := range sep.String() {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			clean.WriteRune(unicode.ToLower(r))
		}
	}
	out := reMultiDash.ReplaceAllString(clean.String(), "-")
	return strings.Trim(out, "-")
}

func argString(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func requireString(args map[string]any, key string) (string, error) {
	s := argString(args, key)
	if s == "" {
		return "", fmt.Errorf("missing required argument %q", key)
	}
	return s, nil
}

func argInt(args map[string]any, key string, fallback int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return fallback
	}
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
	}
	return fallback
}

func argInt64(args map[string]any, key string, fallback int64) int64 {
	v, ok := args[key]
	if !ok || v == nil {
		return fallback
	}
	switch t := v.(type) {
	case float64:
		return int64(t)
	case int:
		return int64(t)
	case int64:
		return t
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func argBool(args map[string]any, key string, fallback bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return fallback
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true", "y", "yes", "1":
			return true
		case "false", "n", "no", "0":
			return false
		}
	}
	return fallback
}

func argObject(args map[string]any, key string) (map[string]any, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

func extractMigrationHeaders(args map[string]any) map[string]string {
	if args == nil {
		return nil
	}
	headers := make(map[string]string)
	if _, ok := args["logMigrationScript"]; ok {
		if argBool(args, "logMigrationScript", false) {
			headers[rest.HeaderLogMigrationScript] = "Y"
		} else {
			headers[rest.HeaderLogMigrationScript] = "N"
		}
	}
	if _, ok := args["adempiereSys"]; ok {
		if argBool(args, "adempiereSys", false) {
			headers[rest.HeaderAdempiereSys] = "Y"
		} else {
			headers[rest.HeaderAdempiereSys] = "N"
		}
	}
	if comment := strings.TrimSpace(argString(args, "migrationScriptComment")); comment != "" {
		sanitized := strings.NewReplacer("\r", " ", "\n", " ").Replace(comment)
		sanitized = strings.TrimSpace(sanitized)
		if sanitized != "" {
			headers[rest.HeaderMigrationScriptComment] = sanitized
		}
	}
	if len(headers) == 0 {
		return nil
	}
	return headers
}

func wrapJSONResult(raw json.RawMessage) map[string]any {
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		pretty.Reset()
		pretty.Write(raw)
	}
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": pretty.String(),
			},
		},
	}
}

func wrapToolError(message string) map[string]any {
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": message,
			},
		},
		"isError": true,
	}
}

func wrapBinaryResult(data []byte, mimeType string) map[string]any {
	encoded := base64.StdEncoding.EncodeToString(data)
	var item map[string]any
	if strings.HasPrefix(mimeType, "image/") {
		item = map[string]any{
			"type":     "image",
			"data":     encoded,
			"mimeType": mimeType,
		}
	} else {
		item = map[string]any{
			"type": "resource",
			"resource": map[string]any{
				"uri":      "data:" + mimeType + ";base64,embedded",
				"mimeType": mimeType,
				"blob":     encoded,
			},
		}
	}
	return map[string]any{
		"content": []map[string]any{item},
	}
}

func wrapYAMLResource(uri, yamlText string) map[string]any {
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "resource",
				"resource": map[string]any{
					"uri":      uri,
					"mimeType": "application/yaml",
					"text":     yamlText,
				},
			},
		},
	}
}

// resolveAttachmentPayload builds the JSON payload for POST .../attachments.
// Remote HTTP mode accepts ONLY base64 (never local file paths or arbitrary URLs).
// Local stdio mode additionally supports local file paths / file:// URIs.
func resolveAttachmentPayload(args map[string]any, allowLocalFiles bool) (map[string]any, error) {
	rawData, ok := args["data"]
	if !ok || rawData == nil {
		return nil, errors.New("'data' argument is required")
	}

	name := strings.TrimSpace(argString(args, "name"))
	if name == "" {
		name = strings.TrimSpace(argString(args, "fileName"))
	}
	var overwrite *bool
	if _, has := args["overwrite"]; has {
		b := argBool(args, "overwrite", false)
		overwrite = &b
	}

	var dataStr string
	switch v := rawData.(type) {
	case map[string]any:
		if name == "" {
			name = strings.TrimSpace(argString(v, "name"))
		}
		if overwrite == nil {
			if _, has := v["overwrite"]; has {
				b := argBool(v, "overwrite", false)
				overwrite = &b
			}
		}
		dataStr = strings.TrimSpace(argString(v, "data"))
		if dataStr == "" {
			return nil, errors.New("attachment object must contain 'data' property")
		}
	case string:
		dataStr = strings.TrimSpace(v)
	default:
		return nil, errors.New("invalid 'data' argument type")
	}

	if dataStr == "" {
		return nil, errors.New("attachment data is empty")
	}

	// Reject remote URLs in all modes to prevent SSRF.
	if u, err := url.Parse(dataStr); err == nil && u.Scheme != "" {
		scheme := strings.ToLower(u.Scheme)
		if scheme == "file" {
			if !allowLocalFiles {
				return nil, errors.New("local file paths are disabled in HTTP mode; provide base64-encoded content with 'name'")
			}
			b, err := os.ReadFile(u.Path)
			if err != nil {
				return nil, err
			}
			if name == "" {
				name = filepath.Base(u.Path)
			}
			return buildAttachmentMap(name, base64.StdEncoding.EncodeToString(b), overwrite), nil
		}
		if len(scheme) > 1 { // Ignore Windows drive letters like C:\
			return nil, fmt.Errorf("remote URL fetching (%s://) is not supported; provide base64-encoded content with 'name'", scheme)
		}
	}

	// Try local file path only in stdio mode.
	if allowLocalFiles {
		if info, err := os.Stat(dataStr); err == nil && !info.IsDir() {
			b, err := os.ReadFile(dataStr)
			if err != nil {
				return nil, err
			}
			if name == "" {
				name = filepath.Base(dataStr)
			}
			return buildAttachmentMap(name, base64.StdEncoding.EncodeToString(b), overwrite), nil
		}
	}

	// Validate base64 payload.
	if name == "" {
		return nil, errors.New("'name' is required when providing base64 attachment data")
	}
	if _, err := decodeBase64Flexible(dataStr); err != nil {
		if allowLocalFiles {
			return nil, fmt.Errorf("cannot resolve attachment as local file or valid base64: %w", err)
		}
		return nil, fmt.Errorf("attachment 'data' must be valid base64 in HTTP mode: %w", err)
	}
	return buildAttachmentMap(name, dataStr, overwrite), nil
}

func buildAttachmentMap(name, base64Data string, overwrite *bool) map[string]any {
	out := map[string]any{
		"name": name,
		"data": base64Data,
	}
	if overwrite != nil {
		out["overwrite"] = *overwrite
	}
	return out
}

// resolveBinaryData decodes upload chunk bytes from base64 (and local file path in stdio mode only).
func resolveBinaryData(input string, allowLocalFiles bool) ([]byte, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, errors.New("'data' cannot be empty")
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		scheme := strings.ToLower(u.Scheme)
		if scheme == "file" {
			if !allowLocalFiles {
				return nil, errors.New("local file paths are disabled in HTTP mode; provide base64-encoded chunk data")
			}
			return os.ReadFile(u.Path)
		}
		if len(scheme) > 1 {
			return nil, fmt.Errorf("remote URL fetching (%s://) is not supported; provide base64-encoded chunk data", scheme)
		}
	}
	if allowLocalFiles {
		if info, err := os.Stat(s); err == nil && !info.IsDir() {
			return os.ReadFile(s)
		}
	}
	decoded, err := decodeBase64Flexible(s)
	if err != nil {
		if allowLocalFiles {
			return nil, fmt.Errorf("cannot resolve chunk data as local file or valid base64: %w", err)
		}
		return nil, fmt.Errorf("chunk 'data' must be valid base64 in HTTP mode: %w", err)
	}
	return decoded, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func escapePath(s string) string {
	return url.PathEscape(s)
}
