package provider

// MediaType is the external-dns webhook protocol content type.
const MediaType = "application/external.dns.webhook+json;version=1"

// DomainFilter is returned by GET / to negotiate managed zones with external-dns.
type DomainFilter struct {
	Filters []string `json:"filters,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

// ProviderSpecificProperty represents provider-specific metadata on an Endpoint.
type ProviderSpecificProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Endpoint matches the external-dns endpoint.Endpoint JSON representation.
type Endpoint struct {
	DNSName          string                     `json:"dnsName"`
	Targets          []string                   `json:"targets"`
	RecordType       string                     `json:"recordType"`
	SetIdentifier    string                     `json:"setIdentifier,omitempty"`
	RecordTTL        int64                      `json:"recordTTL,omitempty"`
	Labels           map[string]string          `json:"labels,omitempty"`
	ProviderSpecific []ProviderSpecificProperty `json:"providerSpecific,omitempty"`
}

// Changes matches the external-dns plan.Changes JSON payload sent to POST /records.
type Changes struct {
	Create    []*Endpoint `json:"create,omitempty"`
	UpdateOld []*Endpoint `json:"updateOld,omitempty"`
	UpdateNew []*Endpoint `json:"updateNew,omitempty"`
	Delete    []*Endpoint `json:"delete,omitempty"`
}
