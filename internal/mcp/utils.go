package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
)

const maxLocalFileBytes int64 = 32 << 20 // 32 MiB cap for local stdio file reads

var reMultiDash = regexp.MustCompile(`-{2,}`)

// latinFoldMap folds Latin-1 Supplement and Latin Extended-A diacritic characters
// to their ASCII base letters (matching Java Normalizer NFD + strip combining marks)
// with zero external dependencies.
var latinFoldMap = map[rune]rune{
	// Latin-1 Supplement
	'À': 'a', 'Á': 'a', 'Â': 'a', 'Ã': 'a', 'Ä': 'a', 'Å': 'a',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'Ç': 'c', 'ç': 'c',
	'Ð': 'd', 'ð': 'd',
	'È': 'e', 'É': 'e', 'Ê': 'e', 'Ë': 'e',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'Ì': 'i', 'Í': 'i', 'Î': 'i', 'Ï': 'i',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'Ñ': 'n', 'ñ': 'n',
	'Ò': 'o', 'Ó': 'o', 'Ô': 'o', 'Õ': 'o', 'Ö': 'o', 'Ø': 'o',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o',
	'Ù': 'u', 'Ú': 'u', 'Û': 'u', 'Ü': 'u',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'Ý': 'y', 'ý': 'y', 'ÿ': 'y',
	// Latin Extended-A
	'Ā': 'a', 'ā': 'a', 'Ă': 'a', 'ă': 'a', 'Ą': 'a', 'ą': 'a',
	'Ć': 'c', 'ć': 'c', 'Ĉ': 'c', 'ĉ': 'c', 'Ċ': 'c', 'ċ': 'c', 'Č': 'c', 'č': 'c',
	'Ď': 'd', 'ď': 'd', 'Đ': 'd', 'đ': 'd',
	'Ē': 'e', 'ē': 'e', 'Ĕ': 'e', 'ĕ': 'e', 'Ė': 'e', 'ė': 'e', 'Ę': 'e', 'ę': 'e', 'Ě': 'e', 'ě': 'e',
	'Ĝ': 'g', 'ĝ': 'g', 'Ğ': 'g', 'ğ': 'g', 'Ġ': 'g', 'ġ': 'g', 'Ģ': 'g', 'ģ': 'g',
	'Ĥ': 'h', 'ĥ': 'h', 'Ħ': 'h', 'ħ': 'h',
	'Ĩ': 'i', 'ĩ': 'i', 'Ī': 'i', 'ī': 'i', 'Ĭ': 'i', 'ĭ': 'i', 'Į': 'i', 'į': 'i', 'İ': 'i', 'ı': 'i',
	'Ĵ': 'j', 'ĵ': 'j',
	'Ķ': 'k', 'ķ': 'k',
	'Ĺ': 'l', 'ĺ': 'l', 'Ļ': 'l', 'ļ': 'l', 'Ľ': 'l', 'ľ': 'l', 'Ŀ': 'l', 'ŀ': 'l', 'Ł': 'l', 'ł': 'l',
	'Ń': 'n', 'ń': 'n', 'Ņ': 'n', 'ņ': 'n', 'Ň': 'n', 'ň': 'n',
	'Ō': 'o', 'ō': 'o', 'Ŏ': 'o', 'ŏ': 'o', 'Ő': 'o', 'ő': 'o',
	'Ŕ': 'r', 'ŕ': 'r', 'Ŗ': 'r', 'ŗ': 'r', 'Ř': 'r', 'ř': 'r',
	'Ś': 's', 'ś': 's', 'Ŝ': 's', 'ŝ': 's', 'Ş': 's', 'ş': 's', 'Š': 's', 'š': 's',
	'Ţ': 't', 'ţ': 't', 'Ť': 't', 'ť': 't', 'Ŧ': 't', 'ŧ': 't',
	'Ũ': 'u', 'ũ': 'u', 'Ū': 'u', 'ū': 'u', 'Ŭ': 'u', 'ŭ': 'u', 'Ů': 'u', 'ů': 'u', 'Ű': 'u', 'ű': 'u', 'Ų': 'u', 'ų': 'u',
	'Ŵ': 'w', 'ŵ': 'w',
	'Ŷ': 'y', 'ŷ': 'y', 'Ÿ': 'y',
	'Ź': 'z', 'ź': 'z', 'Ż': 'z', 'ż': 'z', 'Ž': 'z', 'ž': 'z',
}

// Slugify converts arbitrary iDempiere window/tab/view/process/info names to REST slugs.
func Slugify(input string) string {
	var clean strings.Builder
	clean.Grow(len(input))
	for _, r := range input {
		if unicode.Is(unicode.Mn, r) {
			// Skip Unicode combining diacritical marks (handles pre-decomposed NFD input).
			continue
		}
		if folded, ok := latinFoldMap[r]; ok {
			clean.WriteRune(folded)
			continue
		}
		if unicode.IsSpace(r) || (unicode.IsPunct(r) && r != '-' && r != '_') {
			clean.WriteByte('-')
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			clean.WriteRune(unicode.ToLower(r))
		}
	}
	out := reMultiDash.ReplaceAllString(clean.String(), "-")
	return strings.Trim(out, "-")
}

// buildODataQuery builds a query string preserving literal '$' in OData parameter keys
// (e.g., $top, $skip, $filter, $orderby) while URL-encoding all parameter values.
func buildODataQuery(pairs [][2]string) string {
	var b strings.Builder
	for _, kv := range pairs {
		if kv[0] == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(kv[0])
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(kv[1]))
	}
	return b.String()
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
	if v, ok := args["logMigrationScript"]; ok && v != nil {
		if argBool(args, "logMigrationScript", false) {
			headers[rest.HeaderLogMigrationScript] = "Y"
		} else {
			headers[rest.HeaderLogMigrationScript] = "N"
		}
	}
	if v, ok := args["adempiereSys"]; ok && v != nil {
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
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": strings.TrimSpace(string(raw)),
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
	if v, has := args["overwrite"]; has && v != nil {
		b := argBool(args, "overwrite", false)
		overwrite = &b
	}

	extractFromObj := func(obj map[string]any) (string, error) {
		if name == "" {
			name = strings.TrimSpace(argString(obj, "name"))
		}
		if overwrite == nil {
			if ov, has := obj["overwrite"]; has && ov != nil {
				b := argBool(obj, "overwrite", false)
				overwrite = &b
			}
		}
		s := strings.TrimSpace(argString(obj, "data"))
		if s == "" {
			return "", errors.New("attachment object must contain 'data' property")
		}
		return s, nil
	}

	var dataStr string
	switch v := rawData.(type) {
	case map[string]any:
		var err error
		dataStr, err = extractFromObj(v)
		if err != nil {
			return nil, err
		}
	case string:
		dataStr = strings.TrimSpace(v)
		if strings.HasPrefix(dataStr, "{") {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(dataStr), &parsed); err == nil {
				if _, hasData := parsed["data"]; hasData {
					dataStr, err = extractFromObj(parsed)
					if err != nil {
						return nil, err
					}
				}
			}
		}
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
			localPath := fileURLToPath(u)
			b, err := readLocalFileCapped(localPath, maxLocalFileBytes)
			if err != nil {
				return nil, err
			}
			if name == "" {
				name = filepath.Base(localPath)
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
			b, err := readLocalFileCapped(dataStr, maxLocalFileBytes)
			if err != nil {
				return nil, err
			}
			if name == "" {
				name = filepath.Base(dataStr)
			}
			return buildAttachmentMap(name, base64.StdEncoding.EncodeToString(b), overwrite), nil
		}
	}

	// Validate and normalize base64 payload to standard padded base64 for iDempiere REST.
	if name == "" {
		return nil, errors.New("'name' is required when providing base64 attachment data")
	}
	decoded, err := decodeBase64Flexible(dataStr)
	if err != nil {
		if allowLocalFiles {
			return nil, fmt.Errorf("cannot resolve attachment as local file or valid base64: %w", err)
		}
		return nil, fmt.Errorf("attachment 'data' must be valid base64 in HTTP mode: %w", err)
	}
	return buildAttachmentMap(name, base64.StdEncoding.EncodeToString(decoded), overwrite), nil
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
			return readLocalFileCapped(fileURLToPath(u), maxLocalFileBytes)
		}
		if len(scheme) > 1 {
			return nil, fmt.Errorf("remote URL fetching (%s://) is not supported; provide base64-encoded chunk data", scheme)
		}
	}
	if allowLocalFiles {
		if info, err := os.Stat(s); err == nil && !info.IsDir() {
			return readLocalFileCapped(s, maxLocalFileBytes)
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

func fileURLToPath(u *url.URL) string {
	p := u.Path
	// Normalize Windows drive-letter URIs like file:///C:/dir/file -> C:/dir/file.
	if len(p) >= 3 && p[0] == '/' && ((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) && p[2] == ':' {
		p = p[1:]
	}
	return filepath.FromSlash(p)
}

func readLocalFileCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("local file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("local file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return b, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func escapePath(s string) string {
	return url.PathEscape(s)
}
