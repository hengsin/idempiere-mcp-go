package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultPort                 = "8080"
	DefaultCorsOrigin           = "*"
	DefaultAuthCodeTTL          = 120 * time.Second
	DefaultFlowTTL              = 600 * time.Second
	DefaultHTTPTimeout          = 60 * time.Second
	DefaultConnectTimeout       = 20 * time.Second
	DefaultFirestoreCollection  = "idempiere_mcp_oauth"
	StateStoreMemory            = "memory"
	StateStoreFirestore         = "firestore"
	TransportHTTP               = "http"
	TransportStdio              = "stdio"
)

// Config holds all runtime configuration for idempiere-mcp-go.
type Config struct {
	Transport string // "http" or "stdio"
	Port      string
	PublicURL string // Optional explicit public origin (scheme://host[:port]) for OAuth metadata

	// Target URL configuration
	RestURL                   string            // Single mode: IDEMPIERE_REST_URL
	Targets                   map[string]string // Allowlist mode: MCP_TARGETS (JSON object alias->url)
	AllowDynamicTarget        bool              // Dynamic mode: MCP_ALLOW_DYNAMIC_TARGET=true
	AllowInsecureDynamicHTTP  bool              // Dev-only: MCP_ALLOW_INSECURE_DYNAMIC_HTTP=true

	// Local stdio auth
	RestToken string // IDEMPIERE_REST_TOKEN

	// OAuth 2.1 configuration
	OAuthSecret          []byte
	OAuthSecretEphemeral bool
	AuthCodeTTL          time.Duration
	FlowTTL              time.Duration
	AllowedRedirectSchemes []string

	// State store (memory or firestore)
	StateStore          string
	FirestoreProjectID  string
	FirestoreDatabaseID string
	FirestoreCollection string

	// HTTP / CORS / Logging
	CORSOrigin   string
	HTTPTimeout  time.Duration
	PrintRequest bool
}

// Load reads configuration from environment variables and validates invariants.
func Load(transportOverride string) (*Config, error) {
	cfg := &Config{
		Transport:                strings.ToLower(getEnv("MCP_TRANSPORT", TransportHTTP)),
		Port:                     getEnv("PORT", DefaultPort),
		PublicURL:                normalizeOrigin(getEnv("MCP_PUBLIC_URL", "")),
		RestURL:                  normalizeBaseURL(getEnv("IDEMPIERE_REST_URL", "")),
		AllowDynamicTarget:       getBool("MCP_ALLOW_DYNAMIC_TARGET", false),
		AllowInsecureDynamicHTTP: getBool("MCP_ALLOW_INSECURE_DYNAMIC_HTTP", false),
		RestToken:                strings.TrimSpace(getEnv("IDEMPIERE_REST_TOKEN", "")),
		AuthCodeTTL:              time.Duration(getInt("MCP_OAUTH_AUTH_CODE_TTL_SECONDS", int(DefaultAuthCodeTTL.Seconds()))) * time.Second,
		FlowTTL:                  time.Duration(getInt("MCP_OAUTH_FLOW_TTL_SECONDS", int(DefaultFlowTTL.Seconds()))) * time.Second,
		AllowedRedirectSchemes:   splitCSV(getEnv("MCP_OAUTH_ALLOWED_REDIRECT_SCHEMES", "")),
		StateStore:               strings.ToLower(getEnv("MCP_STATE_STORE", StateStoreMemory)),
		FirestoreProjectID:       firstNonEmpty(getEnv("FIRESTORE_PROJECT_ID", ""), getEnv("GOOGLE_CLOUD_PROJECT", ""), getEnv("GCLOUD_PROJECT", "")),
		FirestoreDatabaseID:      getEnv("FIRESTORE_DATABASE_ID", "(default)"),
		FirestoreCollection:      getEnv("FIRESTORE_COLLECTION", DefaultFirestoreCollection),
		CORSOrigin:               getEnv("MCP_CORS_ORIGIN", DefaultCorsOrigin),
		HTTPTimeout:              time.Duration(getInt("MCP_HTTP_TIMEOUT_SECONDS", int(DefaultHTTPTimeout.Seconds()))) * time.Second,
		PrintRequest:             getBool("MCP_PRINT_REQUEST", false),
	}

	if transportOverride != "" {
		cfg.Transport = strings.ToLower(strings.TrimSpace(transportOverride))
	}
	if cfg.Transport != TransportHTTP && cfg.Transport != TransportStdio {
		return nil, fmt.Errorf("invalid transport %q: must be %q or %q", cfg.Transport, TransportHTTP, TransportStdio)
	}

	if rawTargets := strings.TrimSpace(getEnv("MCP_TARGETS", "")); rawTargets != "" {
		var parsed map[string]string
		if err := json.Unmarshal([]byte(rawTargets), &parsed); err != nil {
			return nil, fmt.Errorf("invalid MCP_TARGETS JSON: %w", err)
		}
		cfg.Targets = make(map[string]string, len(parsed))
		for alias, rawURL := range parsed {
			alias = strings.TrimSpace(alias)
			if alias == "" || strings.ContainsAny(alias, "/\\?&# ") {
				return nil, fmt.Errorf("invalid target alias %q in MCP_TARGETS", alias)
			}
			norm := normalizeBaseURL(rawURL)
			if err := validateStaticBaseURL(norm); err != nil {
				return nil, fmt.Errorf("invalid URL for target %q: %w", alias, err)
			}
			cfg.Targets[alias] = norm
		}
	}

	if cfg.RestURL != "" {
		if err := validateStaticBaseURL(cfg.RestURL); err != nil {
			return nil, fmt.Errorf("invalid IDEMPIERE_REST_URL: %w", err)
		}
	}

	if cfg.PublicURL != "" {
		u, err := url.Parse(cfg.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid MCP_PUBLIC_URL %q: must be scheme://host[:port]", cfg.PublicURL)
		}
	}

	if cfg.Transport == TransportStdio {
		if cfg.RestURL == "" {
			return nil, errors.New("IDEMPIERE_REST_URL is required in stdio mode")
		}
		return cfg, nil
	}

	// HTTP mode validation
	if cfg.RestURL == "" && len(cfg.Targets) == 0 && !cfg.AllowDynamicTarget {
		return nil, errors.New("at least one target mode must be configured: set IDEMPIERE_REST_URL, MCP_TARGETS, or MCP_ALLOW_DYNAMIC_TARGET=true")
	}

	if cfg.StateStore != StateStoreMemory && cfg.StateStore != StateStoreFirestore {
		return nil, fmt.Errorf("invalid MCP_STATE_STORE %q: must be %q or %q", cfg.StateStore, StateStoreMemory, StateStoreFirestore)
	}
	if cfg.StateStore == StateStoreFirestore && cfg.FirestoreProjectID == "" {
		return nil, errors.New("FIRESTORE_PROJECT_ID (or GOOGLE_CLOUD_PROJECT) is required when MCP_STATE_STORE=firestore")
	}

	secret := strings.TrimSpace(firstNonEmpty(getEnv("MCP_OAUTH_SECRET", ""), getEnv("MCP_SECRET", "")))
	if secret != "" {
		cfg.OAuthSecret = []byte(secret)
	} else {
		if cfg.StateStore == StateStoreFirestore {
			return nil, errors.New("MCP_OAUTH_SECRET is required when MCP_STATE_STORE=firestore so tokens and clients survive restarts and scale across instances")
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("failed to generate ephemeral OAuth secret: %w", err)
		}
		cfg.OAuthSecret = []byte(base64.RawURLEncoding.EncodeToString(buf))
		cfg.OAuthSecretEphemeral = true
	}

	return cfg, nil
}

func validateStaticBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	if u.User != nil {
		return errors.New("URL must not contain userinfo")
	}
	return nil
}

func normalizeBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	for strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

func normalizeOrigin(raw string) string {
	return normalizeBaseURL(raw)
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			return trimmed
		}
	}
	return fallback
}

func getBool(key string, fallback bool) bool {
	v := strings.ToLower(getEnv(key, ""))
	switch v {
	case "true", "1", "y", "yes":
		return true
	case "false", "0", "n", "no":
		return false
	default:
		return fallback
	}
}

func getInt(key string, fallback int) int {
	v := getEnv(key, "")
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func splitCSV(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, strings.ToLower(t))
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
