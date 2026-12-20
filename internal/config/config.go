package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAPIURL      = "https://vps4you.hu/api/v2"
	DefaultWebhookAddr = "127.0.0.1:8888"
	DefaultHealthzAddr = "127.0.0.1:8080"
	DefaultHTTPTimeout = 30 * time.Second
	DefaultTTL         = 300
	MinTTL             = 60
	MaxTTL             = 86400
)

// Config holds runtime configuration for the external-dns VPS4You webhook server.
type Config struct {
	APIToken          string
	APIURL            string
	AllowInsecureHTTP bool
	HTTPTimeout       time.Duration
	WebhookAddr       string
	HealthzAddr       string
	DomainFilter      []string
	ExcludeDomains    []string
	DryRun            bool
	DefaultTTL        int
}

// LoadFromEnv loads and validates configuration from environment variables.
func LoadFromEnv() (*Config, error) {
	cfg := &Config{
		APIToken:          strings.TrimSpace(os.Getenv("VPS4YOU_API_TOKEN")),
		APIURL:            envOrDefault("VPS4YOU_API_URL", DefaultAPIURL),
		AllowInsecureHTTP: parseBool(os.Getenv("VPS4YOU_ALLOW_INSECURE_HTTP")),
		HTTPTimeout:       DefaultHTTPTimeout,
		WebhookAddr:       envOrDefault("WEBHOOK_ADDR", DefaultWebhookAddr),
		HealthzAddr:       envOrDefault("HEALTHZ_ADDR", DefaultHealthzAddr),
		DomainFilter:      parseDomainList(os.Getenv("DOMAIN_FILTER")),
		ExcludeDomains:    parseDomainList(os.Getenv("EXCLUDE_DOMAINS")),
		DryRun:            parseBool(os.Getenv("DRY_RUN")),
		DefaultTTL:        DefaultTTL,
	}

	if v := strings.TrimSpace(os.Getenv("VPS4YOU_HTTP_TIMEOUT")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			cfg.HTTPTimeout = time.Duration(secs) * time.Second
		} else if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.HTTPTimeout = d
		}
	}
	if v := strings.TrimSpace(os.Getenv("DEFAULT_TTL")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.DefaultTTL = ClampTTL(n)
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ClampTTL clamps TTL values into the API v2 supported range [60, 86400].
func ClampTTL(ttl int) int {
	if ttl < MinTTL {
		return MinTTL
	}
	if ttl > MaxTTL {
		return MaxTTL
	}
	return ttl
}

// Validate checks required settings and enforces HTTPS unless explicitly allowed.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config must not be nil")
	}
	c.APIToken = strings.TrimSpace(c.APIToken)
	if c.APIToken == "" {
		return errors.New("VPS4YOU_API_TOKEN is required")
	}
	if containsControlOrWhitespace(c.APIToken) {
		return errors.New("VPS4YOU_API_TOKEN must contain only printable non-whitespace ASCII characters")
	}
	if containsControlChar(c.APIURL) {
		return errors.New("VPS4YOU_API_URL must not contain control characters")
	}
	c.APIURL = strings.TrimRight(strings.TrimSpace(c.APIURL), "/")
	if err := ValidateAPIURL(c.APIURL, c.AllowInsecureHTTP); err != nil {
		return err
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = DefaultHTTPTimeout
	}
	if c.WebhookAddr == "" {
		c.WebhookAddr = DefaultWebhookAddr
	}
	if c.HealthzAddr == "" {
		c.HealthzAddr = DefaultHealthzAddr
	}
	if c.DefaultTTL == 0 {
		c.DefaultTTL = DefaultTTL
	}
	c.DefaultTTL = ClampTTL(c.DefaultTTL)
	return nil
}

// ValidateAPIURL enforces HTTPS for non-loopback targets unless allowInsecure is true.
func ValidateAPIURL(raw string, allowInsecure bool) error {
	if containsControlChar(raw) {
		return errors.New("VPS4YOU_API_URL must not contain control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid VPS4YOU_API_URL syntax")
	}
	if u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("VPS4YOU_API_URL must include an http/https scheme and host")
	}
	if u.User != nil {
		return errors.New("VPS4YOU_API_URL must not embed credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("VPS4YOU_API_URL must not contain query parameters or fragments")
	}
	if u.Scheme == "http" && !allowInsecure && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("non-HTTPS VPS4YOU_API_URL %q rejected (set VPS4YOU_ALLOW_INSECURE_HTTP=1 to override)", raw)
	}
	return nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func containsControlOrWhitespace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func parseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func parseDomainList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(p), "."))
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}
