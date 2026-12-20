package vps4you

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vps4you/external-dns-vps4you/internal/config"
)

const (
	maxResponseBytes = 4 << 20 // 4 MiB
	maxErrorMsgBytes = 512
	maxRetries       = 3
	maxRetryDelay    = 15 * time.Second
	baseRetryDelay   = 500 * time.Millisecond
	pageSize         = 100
	maxPages         = 1000
	userAgent        = "external-dns-vps4you/1.0"
)

var bearerPattern = regexp.MustCompile(`(?i)\bbearer\s+\S+`)

// Domain represents a domain returned by GET /api/v2/domains.
type Domain struct {
	ID         int64  `json:"id"`
	Domain     string `json:"domain"`
	TLD        string `json:"tld"`
	StatusCode int    `json:"status_code"`
	Status     string `json:"status"`
}

// DNSRecord represents a DNS record returned by VPS4You API v2.
type DNSRecord struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Prio *int   `json:"prio,omitempty"`
	TTL  int    `json:"ttl"`
	Data string `json:"data"`
}

// RecordMutation is the payload for POST/PATCH /api/v2/domains/{id}/dns.
type RecordMutation struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Data   string `json:"data"`
	TTL    int    `json:"ttl,omitempty"`
	Prio   *int   `json:"prio,omitempty"`
	Weight *int   `json:"weight,omitempty"`
	Port   *int   `json:"port,omitempty"`
}

type paginationMeta struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Total      int `json:"total"`
	TotalPages int `json:"total_pages"`
}

type domainsListResponse struct {
	Data []Domain       `json:"data"`
	Meta paginationMeta `json:"meta"`
}

type dnsListResponse struct {
	Data []DNSRecord    `json:"data"`
	Meta paginationMeta `json:"meta"`
}

type dnsRecordResponse struct {
	Data DNSRecord `json:"data"`
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	RequestID string `json:"request_id"`
}

// APIError represents an HTTP error returned by VPS4You API v2.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		if e.RequestID != "" {
			return fmt.Sprintf("vps4you api error (status=%d code=%s request_id=%s): %s", e.StatusCode, e.Code, e.RequestID, e.Message)
		}
		return fmt.Sprintf("vps4you api error (status=%d code=%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("vps4you api error (status=%d): %s", e.StatusCode, e.Message)
}

// API defines the VPS4You DNS operations required by the external-dns provider.
type API interface {
	ListDomains(ctx context.Context) ([]Domain, error)
	ListDNSRecords(ctx context.Context, domainID int64) ([]DNSRecord, error)
	CreateDNSRecord(ctx context.Context, domainID int64, req RecordMutation) (*DNSRecord, error)
	UpdateDNSRecord(ctx context.Context, domainID, recordID int64, req RecordMutation) (*DNSRecord, error)
	DeleteDNSRecord(ctx context.Context, domainID, recordID int64) error
}

// Client implements API over HTTP using only the Go standard library.
type Client struct {
	baseURL    *url.URL
	token      string
	httpClient *http.Client
	sleep      func(ctx context.Context, d time.Duration) error
}

var errRedirectBlocked = errors.New("vps4you: redirect blocked")

// NewClient creates a validated VPS4You API v2 HTTP client.
func NewClient(cfg *config.Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(cfg.APIURL)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{
		Timeout: cfg.HTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("%w: stopped after 5 redirects", errRedirectBlocked)
			}
			if !sameOrigin(parsed, req.URL) {
				return fmt.Errorf("%w: refusing cross-origin redirect to %s://%s", errRedirectBlocked, req.URL.Scheme, req.URL.Host)
			}
			return nil
		},
	}
	return &Client{
		baseURL:    parsed,
		token:      cfg.APIToken,
		httpClient: hc,
		sleep:      sleepWithContext,
	}, nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) endpoint(path string, query url.Values) string {
	u := *c.baseURL
	u.Path = strings.TrimRight(c.baseURL.Path, "/") + "/" + strings.TrimLeft(path, "/")
	u.RawQuery = query.Encode()
	return u.String()
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
	}

	target := c.endpoint(path, query)
	idempotent := method == http.MethodGet || method == http.MethodDelete || method == http.MethodHead

	for attempt := 0; ; attempt++ {
		var r io.Reader
		if payload != nil {
			r = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, r)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt < maxRetries && idempotent && ctx.Err() == nil && !errors.Is(err, errRedirectBlocked) && !isPermanentTLSError(err) {
				if serr := c.sleep(ctx, backoffDelay(attempt)); serr != nil {
					return serr
				}
				continue
			}
			return fmt.Errorf("request %s failed: %s", method, redact(err.Error(), c.token))
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			if attempt < maxRetries && idempotent && ctx.Err() == nil {
				if serr := c.sleep(ctx, backoffDelay(attempt)); serr != nil {
					return serr
				}
				continue
			}
			return fmt.Errorf("read response: %s", redact(readErr.Error(), c.token))
		}
		if len(raw) > maxResponseBytes {
			return fmt.Errorf("response exceeded %d bytes", maxResponseBytes)
		}

		if attempt < maxRetries && (resp.StatusCode == http.StatusTooManyRequests || (idempotent && isTransientStatus(resp.StatusCode))) {
			if serr := c.sleep(ctx, parseRetryAfter(resp.Header.Get("Retry-After"), attempt)); serr != nil {
				return serr
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return parseAPIError(resp.StatusCode, raw, c.token)
		}

		if out != nil && len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("decode response: %s", redact(err.Error(), c.token))
			}
		}
		return nil
	}
}

func isTransientStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

func backoffDelay(attempt int) time.Duration {
	d := baseRetryDelay << attempt
	if d > maxRetryDelay {
		return maxRetryDelay
	}
	return d
}

func parseRetryAfter(header string, attempt int) time.Duration {
	header = strings.TrimSpace(header)
	if header != "" {
		if secs, err := strconv.Atoi(header); err == nil {
			if secs <= 0 {
				return 0
			}
			d := time.Duration(secs) * time.Second
			if d > maxRetryDelay {
				return maxRetryDelay
			}
			return d
		}
		if t, err := http.ParseTime(header); err == nil {
			d := time.Until(t)
			if d <= 0 {
				return 0
			}
			if d > maxRetryDelay {
				return maxRetryDelay
			}
			return d
		}
	}
	return backoffDelay(attempt)
}

func isPermanentTLSError(err error) bool {
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	return errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid)
}

func parseAPIError(status int, raw []byte, token string) error {
	var parsed apiErrorBody
	if err := json.Unmarshal(raw, &parsed); err == nil && (parsed.Error.Code != "" || parsed.Error.Message != "") {
		msg := redact(parsed.Error.Message, token)
		if len(msg) > maxErrorMsgBytes {
			msg = msg[:maxErrorMsgBytes]
		}
		return &APIError{
			StatusCode: status,
			Code:       redact(parsed.Error.Code, token),
			Message:    msg,
			RequestID:  redact(parsed.RequestID, token),
		}
	}
	// Redact BEFORE truncating so secrets split across the byte boundary cannot leak.
	msg := redact(strings.TrimSpace(string(raw)), token)
	if len(msg) > 256 {
		msg = msg[:256]
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &APIError{StatusCode: status, Message: msg}
}

func redact(s, secret string) string {
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
		if enc := url.QueryEscape(secret); enc != secret {
			s = strings.ReplaceAll(s, enc, "[REDACTED]")
		}
	}
	return bearerPattern.ReplaceAllString(s, "Bearer [REDACTED]")
}

func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	var all []Domain
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(pageSize))
		var resp domainsListResponse
		if err := c.doJSON(ctx, http.MethodGet, "domains", q, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)
		if len(resp.Data) == 0 || (resp.Meta.TotalPages > 0 && page >= resp.Meta.TotalPages) || (resp.Meta.TotalPages == 0 && len(resp.Data) < pageSize) {
			break
		}
	}
	return all, nil
}

func (c *Client) ListDNSRecords(ctx context.Context, domainID int64) ([]DNSRecord, error) {
	if domainID <= 0 {
		return nil, fmt.Errorf("invalid domain ID %d", domainID)
	}
	path := fmt.Sprintf("domains/%s/dns", url.PathEscape(strconv.FormatInt(domainID, 10)))
	var all []DNSRecord
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(pageSize))
		var resp dnsListResponse
		if err := c.doJSON(ctx, http.MethodGet, path, q, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)
		if len(resp.Data) == 0 || (resp.Meta.TotalPages > 0 && page >= resp.Meta.TotalPages) || (resp.Meta.TotalPages == 0 && len(resp.Data) < pageSize) {
			break
		}
	}
	return all, nil
}

func (c *Client) CreateDNSRecord(ctx context.Context, domainID int64, req RecordMutation) (*DNSRecord, error) {
	if domainID <= 0 {
		return nil, fmt.Errorf("invalid domain ID %d", domainID)
	}
	path := fmt.Sprintf("domains/%s/dns", url.PathEscape(strconv.FormatInt(domainID, 10)))
	var resp dnsRecordResponse
	if err := c.doJSON(ctx, http.MethodPost, path, nil, req, &resp); err != nil {
		return nil, err
	}
	rec := resp.Data
	return &rec, nil
}

func (c *Client) UpdateDNSRecord(ctx context.Context, domainID, recordID int64, req RecordMutation) (*DNSRecord, error) {
	if domainID <= 0 || recordID <= 0 {
		return nil, fmt.Errorf("invalid domain/record ID (%d/%d)", domainID, recordID)
	}
	path := fmt.Sprintf(
		"domains/%s/dns/%s",
		url.PathEscape(strconv.FormatInt(domainID, 10)),
		url.PathEscape(strconv.FormatInt(recordID, 10)),
	)
	var resp dnsRecordResponse
	if err := c.doJSON(ctx, http.MethodPatch, path, nil, req, &resp); err != nil {
		return nil, err
	}
	rec := resp.Data
	return &rec, nil
}

func (c *Client) DeleteDNSRecord(ctx context.Context, domainID, recordID int64) error {
	if domainID <= 0 || recordID <= 0 {
		return fmt.Errorf("invalid domain/record ID (%d/%d)", domainID, recordID)
	}
	path := fmt.Sprintf(
		"domains/%s/dns/%s",
		url.PathEscape(strconv.FormatInt(domainID, 10)),
		url.PathEscape(strconv.FormatInt(recordID, 10)),
	)
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}
