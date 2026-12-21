package provider

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/vps4you/external-dns-vps4you/internal/config"
	"github.com/vps4you/external-dns-vps4you/internal/vps4you"
)

type fakeAPI struct {
	mu      sync.Mutex
	domains []vps4you.Domain
	records map[int64][]vps4you.DNSRecord
	listErr map[int64]error
	nextID  int64
	creates int
	updates int
	deletes int
}

func newFakeAPI() *fakeAPI {
	prio := 10
	return &fakeAPI{
		domains: []vps4you.Domain{
			{ID: 1, Domain: "example.hu", StatusCode: 3},
			{ID: 2, Domain: "excluded.hu", StatusCode: 3},
			{ID: 3, Domain: "suspended.hu", StatusCode: 4},
		},
		records: map[int64][]vps4you.DNSRecord{
			1: {
				{ID: 1, Name: "example.hu", Type: "SOA", TTL: 3600, Data: "ns01.adminom.hu. hostmaster.example.hu. 1 3600 600 86400 3600"},
				{ID: 2, Name: "example.hu", Type: "NS", TTL: 3600, Data: "ns01.adminom.hu"},
				{ID: 3, Name: "www.example.hu", Type: "A", TTL: 300, Data: "198.51.100.10"},
				{ID: 4, Name: "www.example.hu", Type: "A", TTL: 300, Data: "198.51.100.11"},
				{ID: 5, Name: "example.hu", Type: "MX", Prio: &prio, TTL: 600, Data: "mail.example.hu"},
				{ID: 6, Name: "_acme-challenge", Type: "TXT", TTL: 120, Data: `"tok-1"`},
			},
			2: {
				{ID: 20, Name: "app.excluded.hu", Type: "A", TTL: 300, Data: "203.0.113.5"},
			},
		},
		nextID: 100,
	}
}

func (f *fakeAPI) ListDomains(context.Context) ([]vps4you.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]vps4you.Domain(nil), f.domains...), nil
}

func (f *fakeAPI) ListDNSRecords(_ context.Context, domainID int64) ([]vps4you.DNSRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		if err, ok := f.listErr[domainID]; ok {
			return nil, err
		}
	}
	return append([]vps4you.DNSRecord(nil), f.records[domainID]...), nil
}

func (f *fakeAPI) CreateDNSRecord(_ context.Context, domainID int64, req vps4you.RecordMutation) (*vps4you.DNSRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	f.creates++
	rec := vps4you.DNSRecord{
		ID:   f.nextID,
		Name: req.Name + ".",
		Type: req.Type,
		Prio: req.Prio,
		TTL:  req.TTL,
		Data: req.Data,
	}
	f.records[domainID] = append(f.records[domainID], rec)
	return &rec, nil
}

func (f *fakeAPI) UpdateDNSRecord(_ context.Context, domainID, recordID int64, req vps4you.RecordMutation) (*vps4you.DNSRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates++
	list := f.records[domainID]
	for i, rec := range list {
		if rec.ID == recordID {
			f.nextID++
			newRec := vps4you.DNSRecord{
				ID:   f.nextID, // Mimic VPS4You API v2 delete+recreate ID bump.
				Name: req.Name + ".",
				Type: req.Type,
				Prio: req.Prio,
				TTL:  req.TTL,
				Data: req.Data,
			}
			list[i] = newRec
			f.records[domainID] = list
			return &newRec, nil
		}
	}
	return nil, &vps4you.APIError{StatusCode: 404, Code: "dns_record_not_found", Message: "not found"}
}

func (f *fakeAPI) DeleteDNSRecord(_ context.Context, domainID, recordID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	list := f.records[domainID]
	out := make([]vps4you.DNSRecord, 0, len(list))
	for _, rec := range list {
		if rec.ID == recordID {
			continue
		}
		out = append(out, rec)
	}
	f.records[domainID] = out
	return nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRecordsExcludesProtectedAndRespectsFilter(t *testing.T) {
	api := newFakeAPI()
	p := New(api, &config.Config{
		DomainFilter:   []string{"example.hu", "excluded.hu"},
		ExcludeDomains: []string{"excluded.hu"},
		DefaultTTL:     300,
	}, discardLogger())

	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatalf("Records: %v", err)
	}
	if len(eps) != 3 {
		t.Fatalf("expected 3 grouped endpoints (A, MX, TXT), got %d: %+v", len(eps), eps)
	}
	for _, ep := range eps {
		if ep.RecordType == "NS" || ep.RecordType == "SOA" {
			t.Fatalf("protected record type leaked: %+v", ep)
		}
		if ep.DNSName == "www.example.hu" && len(ep.Targets) != 2 {
			t.Fatalf("expected grouped A targets, got %+v", ep.Targets)
		}
		if ep.DNSName == "example.hu" && ep.RecordType == "MX" && ep.Targets[0] != "10 mail.example.hu" {
			t.Fatalf("unexpected MX target: %+v", ep.Targets)
		}
		if ep.DNSName == "_acme-challenge.example.hu" && ep.Targets[0] != "tok-1" {
			t.Fatalf("unexpected TXT target: %+v", ep.Targets)
		}
	}
}

func TestAdjustEndpointsClampsTTLAndDropsProtected(t *testing.T) {
	p := New(newFakeAPI(), &config.Config{DefaultTTL: 300}, discardLogger())
	adjusted := p.AdjustEndpoints([]*Endpoint{
		{DNSName: "API.Example.HU.", RecordType: "a", RecordTTL: 10, Targets: []string{"198.51.100.1"}},
		{DNSName: "example.hu", RecordType: "SOA", RecordTTL: 3600, Targets: []string{"ignored"}},
		{DNSName: "example.hu", RecordType: "NS", RecordTTL: 3600, Targets: []string{"ns1.example.hu"}},
		{DNSName: "big.example.hu", RecordType: "CNAME", RecordTTL: 999999, Targets: []string{"API.Example.HU."}},
	})
	if len(adjusted) != 2 {
		t.Fatalf("expected 2 endpoints, got %d", len(adjusted))
	}
	if adjusted[0].DNSName != "api.example.hu" || adjusted[0].RecordType != "A" || adjusted[0].RecordTTL != 60 {
		t.Fatalf("unexpected adjusted[0]: %+v", adjusted[0])
	}
	if adjusted[1].RecordTTL != 86400 || adjusted[1].Targets[0] != "api.example.hu" {
		t.Fatalf("unexpected adjusted[1]: %+v", adjusted[1])
	}
}

func TestApplyChangesCreateUpdateDeleteAndProtectNS_SOA(t *testing.T) {
	api := newFakeAPI()
	p := New(api, &config.Config{DefaultTTL: 300}, discardLogger())

	err := p.ApplyChanges(context.Background(), &Changes{
		Create: []*Endpoint{
			{DNSName: "app.example.hu", RecordType: "A", RecordTTL: 120, Targets: []string{"198.51.100.55"}},
			{DNSName: "example.hu", RecordType: "NS", Targets: []string{"evil.example.net"}},
			{DNSName: "example.hu", RecordType: "SOA", Targets: []string{"evil"}},
			// Duplicate of existing record should be skipped idempotently.
			{DNSName: "www.example.hu", RecordType: "A", RecordTTL: 300, Targets: []string{"198.51.100.10"}},
		},
		UpdateOld: []*Endpoint{
			{DNSName: "_acme-challenge.example.hu", RecordType: "TXT", Targets: []string{"tok-1"}},
		},
		UpdateNew: []*Endpoint{
			{DNSName: "_acme-challenge.example.hu", RecordType: "TXT", RecordTTL: 180, Targets: []string{"tok-2"}},
		},
		Delete: []*Endpoint{
			{DNSName: "www.example.hu", RecordType: "A", Targets: []string{"198.51.100.11"}},
			{DNSName: "example.hu", RecordType: "SOA", Targets: []string{"ns01.adminom.hu. hostmaster.example.hu. 1 3600 600 86400 3600"}},
		},
	})
	if err != nil {
		t.Fatalf("ApplyChanges: %v", err)
	}
	if api.creates != 1 || api.updates != 1 || api.deletes != 1 {
		t.Fatalf("unexpected API mutation counts: creates=%d updates=%d deletes=%d", api.creates, api.updates, api.deletes)
	}
}

func TestApplyChangesDryRunMakesNoMutations(t *testing.T) {
	api := newFakeAPI()
	p := New(api, &config.Config{DryRun: true, DefaultTTL: 300}, discardLogger())
	err := p.ApplyChanges(context.Background(), &Changes{
		Create: []*Endpoint{
			{DNSName: "dry.example.hu", RecordType: "A", Targets: []string{"198.51.100.77"}},
		},
		Delete: []*Endpoint{
			{DNSName: "www.example.hu", RecordType: "A", Targets: []string{"198.51.100.10"}},
		},
	})
	if err != nil {
		t.Fatalf("ApplyChanges dry-run: %v", err)
	}
	if api.creates != 0 || api.updates != 0 || api.deletes != 0 {
		t.Fatalf("expected 0 mutations in dry-run, got creates=%d updates=%d deletes=%d", api.creates, api.updates, api.deletes)
	}
}

func TestApplyChangesRejectsApexCNAME(t *testing.T) {
	api := newFakeAPI()
	p := New(api, &config.Config{DefaultTTL: 300}, discardLogger())
	err := p.ApplyChanges(context.Background(), &Changes{
		Delete: []*Endpoint{
			{DNSName: "www.example.hu", RecordType: "A", Targets: []string{"198.51.100.10"}},
		},
		Create: []*Endpoint{
			{DNSName: "example.hu", RecordType: "CNAME", Targets: []string{"target.example.com"}},
		},
	})
	if err == nil {
		t.Fatal("expected apex CNAME create to fail validation")
	}
	if api.deletes != 0 || api.creates != 0 || api.updates != 0 {
		t.Fatalf("expected zero mutations on pre-validation failure, got creates=%d updates=%d deletes=%d", api.creates, api.updates, api.deletes)
	}
}

func TestApplyChangesMultiTargetUpdateAndIDNAndValidation(t *testing.T) {
	api := newFakeAPI()
	api.domains = append(api.domains, vps4you.Domain{ID: 4, Domain: "árvíz.hu", StatusCode: 3})
	p := New(api, &config.Config{DefaultTTL: 300}, discardLogger())

	// Multi-target A update keeping .10, adding .12, removing .11: create-before-delete (no outage).
	err := p.ApplyChanges(context.Background(), &Changes{
		UpdateOld: []*Endpoint{
			{DNSName: "www.example.hu", RecordType: "A", RecordTTL: 300, Targets: []string{"198.51.100.10", "198.51.100.11"}},
		},
		UpdateNew: []*Endpoint{
			{DNSName: "www.example.hu", RecordType: "A", RecordTTL: 300, Targets: []string{"198.51.100.10", "198.51.100.12"}},
		},
	})
	if err != nil {
		t.Fatalf("multi-target Update: %v", err)
	}
	if api.creates != 1 || api.deletes != 1 || api.updates != 0 {
		t.Fatalf("expected 1 create (add .12) and 1 delete (drop .11), got creates=%d updates=%d deletes=%d", api.creates, api.updates, api.deletes)
	}

	// IDN domain lookup works between UTF-8 zone and punycode endpoint.
	if err := p.ApplyChanges(context.Background(), &Changes{
		Create: []*Endpoint{
			{DNSName: "app.xn--rvz-dla6d.hu", RecordType: "A", RecordTTL: 120, Targets: []string{"198.51.100.99"}},
		},
	}); err != nil {
		t.Fatalf("IDN create: %v", err)
	}

	// Invalid A record rejected before any mutation.
	prevCreates := api.creates
	if err := p.ApplyChanges(context.Background(), &Changes{
		Create: []*Endpoint{
			{DNSName: "bad.example.hu", RecordType: "A", Targets: []string{"not-an-ip"}},
		},
	}); err == nil {
		t.Fatal("expected invalid A record to fail validation")
	}
	if api.creates != prevCreates {
		t.Fatal("unexpected mutation on invalid A record")
	}
}

func TestRecordsSubdomainFilterAndExcludeSubdomain(t *testing.T) {
	api := newFakeAPI()
	api.records[1] = append(api.records[1],
		vps4you.DNSRecord{ID: 30, Name: "app.k8s.example.hu", Type: "A", TTL: 300, Data: "198.51.100.30"},
		vps4you.DNSRecord{ID: 31, Name: "k8s.example.hu", Type: "A", TTL: 300, Data: "198.51.100.31"},
		vps4you.DNSRecord{ID: 32, Name: "secret.k8s.example.hu", Type: "A", TTL: 300, Data: "198.51.100.32"},
		vps4you.DNSRecord{ID: 33, Name: "nested.secret.k8s.example.hu", Type: "A", TTL: 300, Data: "198.51.100.33"},
	)
	p := New(api, &config.Config{
		DomainFilter:   []string{"k8s.example.hu"},
		ExcludeDomains: []string{"secret.k8s.example.hu"},
		DefaultTTL:     300,
	}, discardLogger())

	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatalf("Records: %v", err)
	}
	if len(eps) != 2 {
		t.Fatalf("expected 2 endpoints (k8s.example.hu, app.k8s.example.hu), got %d: %+v", len(eps), eps)
	}
	got := map[string]bool{}
	for _, ep := range eps {
		got[ep.DNSName] = true
	}
	if !got["k8s.example.hu"] || !got["app.k8s.example.hu"] {
		t.Fatalf("unexpected endpoints: %+v", eps)
	}
}

func TestFormatAndNormalizeTargets(t *testing.T) {
	prio := 20
	cases := []struct {
		recType string
		data    string
		prio    *int
		want    string
	}{
		{"CNAME", "Target.Example.HU.", nil, "target.example.hu"},
		{"ALIAS", "Apex.Example.HU.", nil, "apex.example.hu"},
		{"PTR", "Host.Example.HU.", nil, "host.example.hu"},
		{"DNAME", "Other.Example.HU.", nil, "other.example.hu"},
		{"MX", "Mail.Example.HU.", &prio, "20 mail.example.hu"},
		{"MX", "Mail.Example.HU.", nil, "0 mail.example.hu"},
		{"SRV", "10 5 443 SVC.Example.HU.", nil, "10 5 443 svc.example.hu"},
		{"SRV", "5 443 SVC.Example.HU.", &prio, "20 5 443 svc.example.hu"},
		{"TXT", `"Hello World"`, nil, "Hello World"},
	}
	for _, tc := range cases {
		got := formatTarget(tc.recType, tc.data, tc.prio)
		if got != tc.want {
			t.Errorf("formatTarget(%s, %q, %v) = %q, want %q", tc.recType, tc.data, tc.prio, got, tc.want)
		}
	}
	if got := normalizeTarget("MX", "Mail.Example.HU."); got != "10 mail.example.hu" {
		t.Errorf("normalizeTarget(MX, 1-field) = %q, want %q", got, "10 mail.example.hu")
	}
	if got := normalizeTarget("MX", ""); got != "" {
		t.Errorf("normalizeTarget(MX, empty) = %q, want empty", got)
	}
}

func TestRecordsSkipsMissingDNSZone404(t *testing.T) {
	api := newFakeAPI()
	api.domains = append(api.domains, vps4you.Domain{ID: 9, Domain: "nozone.hu", StatusCode: 3})
	api.listErr = map[int64]error{
		9: &vps4you.APIError{StatusCode: 404, Code: "dns_zone_not_found", Message: "DNS zone not found"},
	}
	p := New(api, &config.Config{
		DomainFilter: []string{"example.hu", "nozone.hu"},
		DefaultTTL:   300,
	}, discardLogger())

	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatalf("expected dns_zone_not_found to be skipped, got error: %v", err)
	}
	if len(eps) != 3 {
		t.Fatalf("expected 3 endpoints from example.hu, got %d", len(eps))
	}

	// Other 404 error codes must still fail.
	api.listErr[9] = &vps4you.APIError{StatusCode: 404, Code: "other_not_found", Message: "boom"}
	if _, err := p.Records(context.Background()); err == nil {
		t.Fatal("expected non-dns_zone_not_found 404 to return error")
	}
}
