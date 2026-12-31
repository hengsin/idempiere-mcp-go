package target

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hengsin/idempiere-mcp-go/internal/config"
)

// Mode identifies how target iDempiere REST URLs are resolved.
type Mode string

const (
	ModeSingle    Mode = "single"
	ModeAllowlist Mode = "allowlist"
	ModeDynamic   Mode = "dynamic"
)

// Resolved represents a validated target iDempiere REST backend.
type Resolved struct {
	Alias   string // Empty for single/dynamic modes, set for allowlist mode.
	BaseURL string // Normalized base URL without trailing slash (e.g. https://erp.example.com/api/v1).
	Dynamic bool   // True if supplied dynamically and requires SSRF-guarded HTTP transport.
}

// Resolver maps incoming HTTP requests (or explicit aliases/URLs) to validated iDempiere REST targets.
type Resolver struct {
	singleURL           string
	targets             map[string]string
	allowDynamic        bool
	allowInsecureHTTP   bool
	allowedDynamicPorts []string
	connectTimeout      time.Duration
	requestTimeout      time.Duration
	staticHTTPClient    *http.Client
	dynamicHTTPClient   *http.Client
}

// NewResolver creates a TargetResolver from application configuration.
func NewResolver(cfg *config.Config) *Resolver {
	targets := make(map[string]string, len(cfg.Targets))
	for k, v := range cfg.Targets {
		targets[k] = normalizeURL(v)
	}

	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = config.DefaultHTTPTimeout
	}

	staticTransport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   config.DefaultConnectTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	r := &Resolver{
		singleURL:           normalizeURL(cfg.RestURL),
		targets:             targets,
		allowDynamic:        cfg.AllowDynamicTarget,
		allowInsecureHTTP:   cfg.AllowInsecureDynamicHTTP,
		allowedDynamicPorts: append([]string(nil), cfg.AllowedDynamicPorts...),
		connectTimeout:      config.DefaultConnectTimeout,
		requestTimeout:      timeout,
		staticHTTPClient: &http.Client{
			Timeout:   timeout,
			Transport: staticTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}

	r.dynamicHTTPClient = &http.Client{
		Timeout:   timeout,
		Transport: r.newSSRFSafeTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return r
}

// Mode returns the primary target resolution mode.
func (r *Resolver) Mode() Mode {
	if r.allowDynamic && len(r.targets) == 0 && r.singleURL == "" {
		return ModeDynamic
	}
	if len(r.targets) > 0 && r.singleURL == "" {
		return ModeAllowlist
	}
	return ModeSingle
}

// AllowDynamic reports whether dynamic user-supplied target URLs are enabled.
func (r *Resolver) AllowDynamic() bool {
	return r.allowDynamic
}

// HasAllowlist reports whether named allowlist targets are configured.
func (r *Resolver) HasAllowlist() bool {
	return len(r.targets) > 0
}

// HasSingle reports whether a default single target URL is configured.
func (r *Resolver) HasSingle() bool {
	return r.singleURL != ""
}

// SingleURL returns the configured default target URL, if any.
func (r *Resolver) SingleURL() string {
	return r.singleURL
}

// Aliases returns a slice of configured allowlist aliases.
func (r *Resolver) Aliases() []string {
	out := make([]string, 0, len(r.targets))
	for k := range r.targets {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ResolveByAlias resolves a named allowlist target.
func (r *Resolver) ResolveByAlias(alias string) (*Resolved, error) {
	u, ok := r.targets[strings.TrimSpace(alias)]
	if !ok {
		return nil, fmt.Errorf("unknown target alias %q", alias)
	}
	return &Resolved{Alias: alias, BaseURL: u, Dynamic: false}, nil
}

// ResolveSingle resolves the configured single target.
func (r *Resolver) ResolveSingle() (*Resolved, error) {
	if r.singleURL == "" {
		return nil, errors.New("no default target URL configured")
	}
	return &Resolved{BaseURL: r.singleURL, Dynamic: false}, nil
}

// ResolveDynamic validates and normalizes a user-supplied target URL.
func (r *Resolver) ResolveDynamic(rawURL string) (*Resolved, error) {
	if !r.allowDynamic {
		return nil, errors.New("dynamic target URLs are disabled on this server")
	}
	normalized, err := ValidateDynamicURLWithPorts(rawURL, r.allowInsecureHTTP, r.allowedDynamicPorts)
	if err != nil {
		return nil, err
	}
	return &Resolved{BaseURL: normalized, Dynamic: true}, nil
}

// ResolveFromParams resolves a target given an optional route alias and optional dynamic query parameter.
func (r *Resolver) ResolveFromParams(alias, dynamicParam string) (*Resolved, error) {
	if alias != "" {
		return r.ResolveByAlias(alias)
	}
	if strings.TrimSpace(dynamicParam) != "" {
		return r.ResolveDynamic(dynamicParam)
	}
	if r.singleURL != "" {
		return r.ResolveSingle()
	}
	if r.allowDynamic {
		return nil, errors.New("missing required target query parameter (?target=https://...)")
	}
	return nil, errors.New("no matching target configured")
}

// HTTPClient returns the appropriate HTTP client for the resolved target.
func (r *Resolver) HTTPClient(res *Resolved) *http.Client {
	if res != nil && res.Dynamic {
		return r.dynamicHTTPClient
	}
	return r.staticHTTPClient
}

// ValidateDynamicURL performs syntax, scheme, and literal-IP checks on a dynamic target URL.
// DNS resolution and post-resolution IP blocking happen at connect time inside the SSRF-safe dialer
// to prevent DNS rebinding attacks.
func ValidateDynamicURL(raw string, allowInsecureHTTP bool) (string, error) {
	return ValidateDynamicURLWithPorts(raw, allowInsecureHTTP, nil)
}

// ValidateDynamicURLWithPorts validates a dynamic target URL with an optional port allowlist.
func ValidateDynamicURLWithPorts(raw string, allowInsecureHTTP bool, allowedPorts []string) (string, error) {
	s := normalizeURL(raw)
	if s == "" {
		return "", errors.New("target URL is required")
	}
	if len(s) > 1024 {
		return "", errors.New("target URL is too long")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid target URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowInsecureHTTP && scheme == "http") {
		return "", fmt.Errorf("target URL must use https:// scheme (got %q)", u.Scheme)
	}
	if u.User != nil {
		return "", errors.New("target URL must not contain credentials")
	}
	if u.Fragment != "" {
		return "", errors.New("target URL must not contain a fragment")
	}
	if u.RawQuery != "" {
		return "", errors.New("target URL must not contain query parameters")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("target URL is missing host")
	}

	// Validate port if explicitly supplied, and enforce optional port allowlist.
	effectivePort := u.Port()
	if effectivePort != "" {
		pNum, err := strconv.Atoi(effectivePort)
		if err != nil || pNum < 1 || pNum > 65535 {
			return "", fmt.Errorf("invalid target port %q", effectivePort)
		}
	} else if scheme == "https" {
		effectivePort = "443"
	} else {
		effectivePort = "80"
	}
	if len(allowedPorts) > 0 && !slices.Contains(allowedPorts, effectivePort) {
		return "", fmt.Errorf("target port %s is not allowed", effectivePort)
	}

	// Reject obvious local/internal hostnames early (including trailing-dot FQDNs).
	lowerHost := strings.TrimRight(strings.ToLower(host), ".")
	if !allowInsecureHTTP && (lowerHost == "" ||
		lowerHost == "localhost" ||
		strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".internal") ||
		strings.HasSuffix(lowerHost, ".local")) {
		return "", fmt.Errorf("target host %q is not allowed", host)
	}

	// Reject literal private/reserved IPs early (unless insecure dev HTTP is enabled).
	if addr, err := netip.ParseAddr(host); err == nil {
		if !allowInsecureHTTP && IsBlockedAddr(addr) {
			return "", fmt.Errorf("target IP address %s is not allowed", addr)
		}
	}

	// Ensure canonical scheme/host and remove trailing slashes.
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path == "" {
		u.Path = "/api/v1"
	}
	return u.String(), nil
}

// IsBlockedAddr reports whether an IP address is private, loopback, link-local, metadata,
// multicast, unspecified, or otherwise unsafe for outbound dynamic SSRF requests.
func IsBlockedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}

	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This" network (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),   // Carrier-grade NAT (RFC 6598)
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / cloud metadata (RFC 3927)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
	netip.MustParsePrefix("::/128"),          // Unspecified IPv6
	netip.MustParsePrefix("::1/128"),         // Loopback IPv6
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard-only prefix
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling (RFC 3056)
	netip.MustParsePrefix("fc00::/7"),        // Unique local address
	netip.MustParsePrefix("fe80::/10"),       // Link-local IPv6
}

// newSSRFSafeTransport builds an http.Transport that never uses proxies for dynamic targets
// and validates every resolved IP address at socket connect time (defeating DNS rebinding).
func (r *Resolver) newSSRFSafeTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   r.connectTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if r.allowInsecureHTTP {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid dial address %q: %w", address, err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid resolved IP %q: %w", host, err)
			}
			if IsBlockedAddr(addr) {
				return fmt.Errorf("blocked outbound connection to non-public IP %s", addr)
			}
			return nil
		},
	}

	return &http.Transport{
		Proxy:                 nil, // Never bypass SSRF controls via HTTP_PROXY
		DialContext:           dialer.DialContext,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func normalizeURL(raw string) string {
	s := strings.TrimSpace(raw)
	for strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

// DisplayHost returns a clean scheme://host[:port] representation for UI/consent display.
func DisplayHost(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return baseURL
	}
	return u.Scheme + "://" + u.Host
}

// CheckRedirectError reports whether an error came from a blocked redirect.
func CheckRedirectError(statusCode int) bool {
	return statusCode >= 300 && statusCode < 400
}

// ValidateResolvedIPs validates all DNS-resolved IPs for a host against IsBlockedAddr.
func ValidateResolvedIPs(ctx context.Context, host string, resolver *net.Resolver) error {
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("host %q resolved to no IP addresses", host)
	}
	for _, ip := range ips {
		if IsBlockedAddr(ip) {
			return fmt.Errorf("host %q resolved to blocked IP %s", host, ip)
		}
	}
	return nil
}
