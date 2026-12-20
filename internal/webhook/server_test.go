package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vps4you/external-dns-vps4you/internal/config"
	"github.com/vps4you/external-dns-vps4you/internal/provider"
	"github.com/vps4you/external-dns-vps4you/internal/vps4you"
)

type stubAPI struct {
	domains []vps4you.Domain
	records map[int64][]vps4you.DNSRecord
	created []vps4you.RecordMutation
}

func (s *stubAPI) ListDomains(context.Context) ([]vps4you.Domain, error) {
	return s.domains, nil
}
func (s *stubAPI) ListDNSRecords(_ context.Context, id int64) ([]vps4you.DNSRecord, error) {
	return s.records[id], nil
}
func (s *stubAPI) CreateDNSRecord(_ context.Context, id int64, req vps4you.RecordMutation) (*vps4you.DNSRecord, error) {
	s.created = append(s.created, req)
	rec := vps4you.DNSRecord{ID: 55, Name: req.Name, Type: req.Type, TTL: req.TTL, Data: req.Data}
	s.records[id] = append(s.records[id], rec)
	return &rec, nil
}
func (s *stubAPI) UpdateDNSRecord(_ context.Context, _ int64, id int64, req vps4you.RecordMutation) (*vps4you.DNSRecord, error) {
	rec := vps4you.DNSRecord{ID: id + 1, Name: req.Name, Type: req.Type, TTL: req.TTL, Data: req.Data}
	return &rec, nil
}
func (s *stubAPI) DeleteDNSRecord(context.Context, int64, int64) error { return nil }

func newTestWebhookServer() (*Server, *stubAPI) {
	api := &stubAPI{
		domains: []vps4you.Domain{{ID: 7, Domain: "example.hu", StatusCode: 3}},
		records: map[int64][]vps4you.DNSRecord{
			7: {
				{ID: 1, Name: "example.hu", Type: "SOA", TTL: 3600, Data: "ns01.adminom.hu. hostmaster.example.hu. 1 3600 600 86400 3600"},
				{ID: 2, Name: "app.example.hu", Type: "A", TTL: 300, Data: "198.51.100.1"},
			},
		},
	}
	cfg := &config.Config{
		DomainFilter:   []string{"example.hu"},
		ExcludeDomains: []string{"internal.example.hu"},
		DefaultTTL:     300,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(provider.New(api, cfg, logger), logger), api
}

func TestNegotiateAndRecords(t *testing.T) {
	srv, _ := newTestWebhookServer()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// GET /
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.Header.Set("Accept", provider.MediaType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != provider.MediaType {
		t.Fatalf("Content-Type = %q, want %q", ct, provider.MediaType)
	}
	var df provider.DomainFilter
	if err := json.NewDecoder(resp.Body).Decode(&df); err != nil {
		t.Fatalf("decode filter: %v", err)
	}
	if len(df.Filters) != 1 || df.Filters[0] != "example.hu" {
		t.Fatalf("unexpected filter: %+v", df)
	}

	// Incompatible Accept -> 406.
	badReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	badReq.Header.Set("Accept", "application/xml")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("GET / bad Accept: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotAcceptable {
		t.Fatalf("expected 406, got %d", badResp.StatusCode)
	}

	// GET /records
	recResp, err := http.Get(ts.URL + "/records")
	if err != nil {
		t.Fatalf("GET /records: %v", err)
	}
	defer recResp.Body.Close()
	var eps []*provider.Endpoint
	if err := json.NewDecoder(recResp.Body).Decode(&eps); err != nil {
		t.Fatalf("decode endpoints: %v", err)
	}
	if len(eps) != 1 || eps[0].DNSName != "app.example.hu" {
		t.Fatalf("unexpected endpoints: %+v", eps)
	}
}

func TestApplyChangesAndAdjustEndpointsAndBodyLimit(t *testing.T) {
	srv, api := newTestWebhookServer()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// POST /adjustendpoints
	body, _ := json.Marshal([]*provider.Endpoint{
		{DNSName: "WEB.Example.HU.", RecordType: "a", RecordTTL: 5, Targets: []string{"198.51.100.9"}},
	})
	adjResp, err := http.Post(ts.URL+"/adjustendpoints", provider.MediaType, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /adjustendpoints: %v", err)
	}
	defer adjResp.Body.Close()
	if adjResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /adjustendpoints status = %d", adjResp.StatusCode)
	}
	var adjusted []*provider.Endpoint
	if err := json.NewDecoder(adjResp.Body).Decode(&adjusted); err != nil {
		t.Fatalf("decode adjusted: %v", err)
	}
	if len(adjusted) != 1 || adjusted[0].RecordTTL != 60 || adjusted[0].DNSName != "web.example.hu" {
		t.Fatalf("unexpected adjusted: %+v", adjusted)
	}

	// POST /records
	changes, _ := json.Marshal(provider.Changes{
		Create: []*provider.Endpoint{
			{DNSName: "new.example.hu", RecordType: "A", RecordTTL: 120, Targets: []string{"198.51.100.42"}},
		},
	})
	chgResp, err := http.Post(ts.URL+"/records", provider.MediaType, bytes.NewReader(changes))
	if err != nil {
		t.Fatalf("POST /records: %v", err)
	}
	_ = chgResp.Body.Close()
	if chgResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /records status = %d, want 204", chgResp.StatusCode)
	}
	if len(api.created) != 1 || api.created[0].Data != "198.51.100.42" {
		t.Fatalf("expected created record, got %+v", api.created)
	}

	// Oversized body -> 413 Request Entity Too Large.
	huge := `{"create":[{"dnsName":"` + strings.Repeat("a", MaxBodyBytes+1024) + `"}]}`
	bigResp, err := http.Post(ts.URL+"/records", provider.MediaType, strings.NewReader(huge))
	if err != nil {
		t.Fatalf("POST oversized /records: %v", err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", bigResp.StatusCode)
	}

	// Apex CNAME validation error -> 400 Bad Request (no mutations).
	apexCNAME, _ := json.Marshal(provider.Changes{
		Create: []*provider.Endpoint{
			{DNSName: "example.hu", RecordType: "CNAME", Targets: []string{"target.example.com"}},
		},
	})
	valResp, err := http.Post(ts.URL+"/records", provider.MediaType, bytes.NewReader(apexCNAME))
	if err != nil {
		t.Fatalf("POST apex CNAME /records: %v", err)
	}
	_ = valResp.Body.Close()
	if valResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for apex CNAME, got %d", valResp.StatusCode)
	}
}

func TestHealthzHandler(t *testing.T) {
	var draining atomic.Bool
	ts := httptest.NewServer(NewHealthzHandler(&draining))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	draining.Store(true)
	resp2, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz draining: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while draining, got %d", resp2.StatusCode)
	}
}
