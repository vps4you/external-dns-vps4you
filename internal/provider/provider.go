package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/vps4you/external-dns-vps4you/internal/config"
	"github.com/vps4you/external-dns-vps4you/internal/vps4you"
)

var allowedRecordTypes = map[string]bool{
	"A":     true,
	"AAAA":  true,
	"ALIAS": true,
	"CAA":   true,
	"CNAME": true,
	"DNAME": true,
	"DS":    true,
	"MX":    true,
	"NAPTR": true,
	"PTR":   true,
	"SSHFP": true,
	"SRV":   true,
	"TLSA":  true,
	"TXT":   true,
}

var (
	protectedRecordTypes = map[string]bool{
		"NS":  true,
		"SOA": true,
	}
	hostnameRegexp = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.?$`)
)

// ValidationError indicates a client-side DNS change payload error (mapped to HTTP 400).
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

// Provider bridges Kubernetes external-dns webhook calls to VPS4You API v2.
type Provider struct {
	api        vps4you.API
	filters    []string
	exclude    []string
	dryRun     bool
	defaultTTL int
	logger     *slog.Logger
}

// New constructs a new Provider.
func New(api vps4you.API, cfg *config.Config, logger *slog.Logger) *Provider {
	if logger == nil {
		logger = slog.Default()
	}
	return &Provider{
		api:        api,
		filters:    normalizeList(cfg.DomainFilter),
		exclude:    normalizeList(cfg.ExcludeDomains),
		dryRun:     cfg.DryRun,
		defaultTTL: config.ClampTTL(cfg.DefaultTTL),
		logger:     logger,
	}
}

// NegotiateDomainFilter returns the configured domain include/exclude filters.
func (p *Provider) NegotiateDomainFilter() DomainFilter {
	return DomainFilter{
		Filters: append([]string(nil), p.filters...),
		Exclude: append([]string(nil), p.exclude...),
	}
}

func (p *Provider) isDomainAllowed(domain string) bool {
	d := normalizeDNSName(domain)
	if d == "" {
		return false
	}
	for _, ex := range p.exclude {
		if d == ex || strings.HasSuffix(d, "."+ex) {
			return false
		}
	}
	if len(p.filters) == 0 {
		return true
	}
	for _, flt := range p.filters {
		if d == flt || strings.HasSuffix(d, "."+flt) {
			return true
		}
	}
	return false
}

func (p *Provider) zoneMayContainAllowedRecords(zoneDomain string) bool {
	z := normalizeDNSName(zoneDomain)
	if z == "" {
		return false
	}
	for _, ex := range p.exclude {
		if z == ex || strings.HasSuffix(z, "."+ex) {
			return false
		}
	}
	if len(p.filters) == 0 {
		return true
	}
	for _, flt := range p.filters {
		if z == flt || strings.HasSuffix(z, "."+flt) || strings.HasSuffix(flt, "."+z) {
			return true
		}
	}
	return false
}

func (p *Provider) activeAllowedZones(ctx context.Context) ([]vps4you.Domain, error) {
	domains, err := p.api.ListDomains(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]vps4you.Domain, 0, len(domains))
	for _, d := range domains {
		if d.StatusCode != 3 {
			continue
		}
		norm := normalizeDNSName(d.Domain)
		if !p.zoneMayContainAllowedRecords(norm) {
			continue
		}
		d.Domain = norm
		out = append(out, d)
	}
	// Longest suffix first so zone matching is deterministic.
	sort.Slice(out, func(i, j int) bool {
		return len(out[i].Domain) > len(out[j].Domain)
	})
	return out, nil
}

func findZoneForName(zones []vps4you.Domain, dnsName string) *vps4you.Domain {
	norm := normalizeDNSName(dnsName)
	for i := range zones {
		z := zones[i].Domain
		if norm == z || strings.HasSuffix(norm, "."+z) {
			return &zones[i]
		}
	}
	return nil
}

// Records returns all mutable DNS records across allowed active zones as external-dns Endpoints.
// Protected NS and SOA records are always excluded.
func (p *Provider) Records(ctx context.Context) ([]*Endpoint, error) {
	zones, err := p.activeAllowedZones(ctx)
	if err != nil {
		return nil, err
	}

	type groupKey struct {
		name string
		typ  string
	}
	grouped := make(map[groupKey]*Endpoint)
	order := make([]groupKey, 0)

	for _, zone := range zones {
		records, err := p.api.ListDNSRecords(ctx, zone.ID)
		if err != nil {
			var apiErr *vps4you.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == "dns_zone_not_found" {
				p.logger.Warn("skipping zone with missing DNS zone", "zone", zone.Domain, "domain_id", zone.ID, "error", apiErr.Message)
				continue
			}
			return nil, fmt.Errorf("list records for zone %s: %w", zone.Domain, err)
		}
		for _, rec := range records {
			recType := strings.ToUpper(strings.TrimSpace(rec.Type))
			if protectedRecordTypes[recType] || !allowedRecordTypes[recType] {
				continue
			}
			fqdn := resolveRecordFQDN(rec.Name, zone.Domain)
			if !p.isDomainAllowed(fqdn) {
				continue
			}
			target := formatTarget(recType, rec.Data, rec.Prio)
			if fqdn == "" || target == "" {
				continue
			}
			key := groupKey{name: fqdn, typ: recType}
			ep, exists := grouped[key]
			if !exists {
				ep = &Endpoint{
					DNSName:    fqdn,
					RecordType: recType,
					RecordTTL:  int64(config.ClampTTL(rec.TTL)),
					Targets:    []string{target},
				}
				grouped[key] = ep
				order = append(order, key)
				continue
			}
			if !containsString(ep.Targets, target) {
				ep.Targets = append(ep.Targets, target)
			}
		}
	}

	result := make([]*Endpoint, 0, len(order))
	for _, key := range order {
		result = append(result, grouped[key])
	}
	return result, nil
}

// AdjustEndpoints validates and normalizes endpoints: lowercases names, trims trailing dots,
// uppercases types, excludes protected NS/SOA records, and clamps TTL to [60, 86400].
func (p *Provider) AdjustEndpoints(endpoints []*Endpoint) []*Endpoint {
	out := make([]*Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		if ep == nil {
			continue
		}
		recType := strings.ToUpper(strings.TrimSpace(ep.RecordType))
		if protectedRecordTypes[recType] || !allowedRecordTypes[recType] {
			continue
		}
		name := normalizeDNSName(ep.DNSName)
		if name == "" {
			continue
		}
		ttl := p.defaultTTL
		if ep.RecordTTL > 0 {
			ttl = config.ClampTTL(int(ep.RecordTTL))
		}
		targets := make([]string, 0, len(ep.Targets))
		for _, t := range ep.Targets {
			nt := normalizeTarget(recType, t)
			if nt != "" && !containsString(targets, nt) {
				targets = append(targets, nt)
			}
		}
		if len(targets) == 0 {
			continue
		}
		cp := *ep
		cp.DNSName = name
		cp.RecordType = recType
		cp.RecordTTL = int64(ttl)
		cp.Targets = targets
		out = append(out, &cp)
	}
	return out
}

// ApplyChanges reconciles create, update, and delete operations against VPS4You API v2.
func (p *Provider) ApplyChanges(ctx context.Context, changes *Changes) error {
	if changes == nil {
		return nil
	}
	if len(changes.Create) == 0 && len(changes.UpdateOld) == 0 && len(changes.UpdateNew) == 0 && len(changes.Delete) == 0 {
		return nil
	}

	zones, err := p.activeAllowedZones(ctx)
	if err != nil {
		return err
	}

	// Pre-validate ALL creates and updates before performing any mutation to prevent partial failures.
	if err := p.preValidateChanges(zones, changes); err != nil {
		return err
	}

	// Cache zone record snapshots lazily so we only query zones touched by changes.
	zoneCache := make(map[int64][]vps4you.DNSRecord)
	getZoneRecords := func(zoneID int64) ([]vps4you.DNSRecord, error) {
		if recs, ok := zoneCache[zoneID]; ok {
			return recs, nil
		}
		recs, err := p.api.ListDNSRecords(ctx, zoneID)
		if err != nil {
			return nil, err
		}
		zoneCache[zoneID] = recs
		return recs, nil
	}

	// 1. Deletes
	for _, ep := range changes.Delete {
		if err := p.applyDelete(ctx, zones, getZoneRecords, zoneCache, ep); err != nil {
			return err
		}
	}

	// 2. Updates (pair UpdateOld[i] with UpdateNew[i] when lengths match; otherwise delete old then create new).
	if len(changes.UpdateOld) == len(changes.UpdateNew) && len(changes.UpdateNew) > 0 {
		for i := range changes.UpdateNew {
			if err := p.applyUpdatePair(ctx, zones, getZoneRecords, zoneCache, changes.UpdateOld[i], changes.UpdateNew[i]); err != nil {
				return err
			}
		}
	} else {
		for _, oldEp := range changes.UpdateOld {
			if err := p.applyDelete(ctx, zones, getZoneRecords, zoneCache, oldEp); err != nil {
				return err
			}
		}
		for _, newEp := range changes.UpdateNew {
			if err := p.applyCreate(ctx, zones, getZoneRecords, zoneCache, newEp); err != nil {
				return err
			}
		}
	}

	// 3. Creates
	for _, ep := range changes.Create {
		if err := p.applyCreate(ctx, zones, getZoneRecords, zoneCache, ep); err != nil {
			return err
		}
	}

	return nil
}

func (p *Provider) preValidateChanges(zones []vps4you.Domain, changes *Changes) error {
	for _, ep := range changes.UpdateNew {
		if err := p.validateEndpointForMutation(zones, ep, "update"); err != nil {
			return err
		}
	}
	for _, ep := range changes.Create {
		if err := p.validateEndpointForMutation(zones, ep, "create"); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) validateEndpointForMutation(zones []vps4you.Domain, ep *Endpoint, op string) error {
	if ep == nil {
		return nil
	}
	recType := strings.ToUpper(strings.TrimSpace(ep.RecordType))
	if protectedRecordTypes[recType] {
		return nil
	}
	if !allowedRecordTypes[recType] {
		return &ValidationError{Message: fmt.Sprintf("unsupported record type %q for %s", recType, ep.DNSName)}
	}
	name := normalizeDNSName(ep.DNSName)
	if name == "" || !p.isDomainAllowed(name) {
		return nil
	}
	zone := findZoneForName(zones, name)
	if zone == nil {
		return nil
	}
	if recType == "CNAME" && name == zone.Domain {
		return &ValidationError{Message: fmt.Sprintf("CNAME record cannot be %sd at zone apex %s", op, zone.Domain)}
	}
	ttl := p.defaultTTL
	if ep.RecordTTL > 0 {
		ttl = config.ClampTTL(int(ep.RecordTTL))
	}
	for _, rawTarget := range ep.Targets {
		if _, err := buildMutation(name, recType, rawTarget, ttl); err != nil {
			return &ValidationError{Message: fmt.Sprintf("invalid %s target for %s %s: %s", op, recType, name, err.Error())}
		}
	}
	return nil
}

func normalizeCachedRecord(rec vps4you.DNSRecord, mut vps4you.RecordMutation) vps4you.DNSRecord {
	if strings.EqualFold(mut.Type, "SRV") && mut.Weight != nil && mut.Port != nil && len(strings.Fields(rec.Data)) == 1 {
		rec.Data = fmt.Sprintf("%d %d %s", *mut.Weight, *mut.Port, strings.TrimSpace(rec.Data))
	}
	return rec
}

func (p *Provider) applyCreate(
	ctx context.Context,
	zones []vps4you.Domain,
	getRecords func(int64) ([]vps4you.DNSRecord, error),
	zoneCache map[int64][]vps4you.DNSRecord,
	ep *Endpoint,
) error {
	if ep == nil {
		return nil
	}
	recType := strings.ToUpper(strings.TrimSpace(ep.RecordType))
	if protectedRecordTypes[recType] {
		p.logger.Warn("ignoring create on protected record type", "type", recType, "name", ep.DNSName)
		return nil
	}
	if !allowedRecordTypes[recType] {
		return fmt.Errorf("unsupported record type %q for %s", recType, ep.DNSName)
	}
	name := normalizeDNSName(ep.DNSName)
	if !p.isDomainAllowed(name) {
		return nil
	}
	zone := findZoneForName(zones, name)
	if zone == nil {
		p.logger.Warn("no active zone for record create", "name", name, "type", recType)
		return nil
	}
	if recType == "CNAME" && name == zone.Domain {
		return fmt.Errorf("CNAME record cannot be created at zone apex %s", zone.Domain)
	}

	ttl := p.defaultTTL
	if ep.RecordTTL > 0 {
		ttl = config.ClampTTL(int(ep.RecordTTL))
	}

	existing, err := getRecords(zone.ID)
	if err != nil {
		return err
	}

	for _, rawTarget := range ep.Targets {
		mut, err := buildMutation(name, recType, rawTarget, ttl)
		if err != nil {
			return fmt.Errorf("invalid target for %s %s: %w", recType, name, err)
		}
		if findMatchingRecordIndex(existing, zone.Domain, name, recType, rawTarget) >= 0 {
			continue
		}
		if p.dryRun {
			p.logger.Info("dry-run create record", "zone", zone.Domain, "name", name, "type", recType, "ttl", ttl)
			continue
		}
		created, err := p.api.CreateDNSRecord(ctx, zone.ID, mut)
		if err != nil {
			return fmt.Errorf("create %s %s: %w", recType, name, err)
		}
		if created != nil && created.ID > 0 {
			existing = append(existing, normalizeCachedRecord(*created, mut))
			zoneCache[zone.ID] = existing
		} else {
			delete(zoneCache, zone.ID)
		}
	}
	return nil
}

func (p *Provider) applyDelete(
	ctx context.Context,
	zones []vps4you.Domain,
	getRecords func(int64) ([]vps4you.DNSRecord, error),
	zoneCache map[int64][]vps4you.DNSRecord,
	ep *Endpoint,
) error {
	if ep == nil {
		return nil
	}
	recType := strings.ToUpper(strings.TrimSpace(ep.RecordType))
	if protectedRecordTypes[recType] {
		p.logger.Warn("ignoring delete on protected record type", "type", recType, "name", ep.DNSName)
		return nil
	}
	name := normalizeDNSName(ep.DNSName)
	if !p.isDomainAllowed(name) {
		return nil
	}
	zone := findZoneForName(zones, name)
	if zone == nil {
		return nil
	}
	existing, err := getRecords(zone.ID)
	if err != nil {
		return err
	}

	for _, rawTarget := range ep.Targets {
		for {
			idx := findMatchingRecordIndex(existing, zone.Domain, name, recType, rawTarget)
			if idx < 0 {
				break
			}
			rec := existing[idx]
			if protectedRecordTypes[strings.ToUpper(strings.TrimSpace(rec.Type))] {
				break
			}
			if p.dryRun {
				p.logger.Info("dry-run delete record", "zone", zone.Domain, "record_id", rec.ID, "name", name, "type", recType)
				existing = append(existing[:idx], existing[idx+1:]...)
				zoneCache[zone.ID] = existing
				continue
			}
			if err := p.api.DeleteDNSRecord(ctx, zone.ID, rec.ID); err != nil {
				var apiErr *vps4you.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
					return fmt.Errorf("delete %s %s (id=%d): %w", recType, name, rec.ID, err)
				}
			}
			existing = append(existing[:idx], existing[idx+1:]...)
			zoneCache[zone.ID] = existing
		}
	}
	return nil
}

func (p *Provider) applyUpdatePair(
	ctx context.Context,
	zones []vps4you.Domain,
	getRecords func(int64) ([]vps4you.DNSRecord, error),
	zoneCache map[int64][]vps4you.DNSRecord,
	oldEp, newEp *Endpoint,
) error {
	if oldEp == nil || newEp == nil {
		return nil
	}
	oldType := strings.ToUpper(strings.TrimSpace(oldEp.RecordType))
	newType := strings.ToUpper(strings.TrimSpace(newEp.RecordType))
	if protectedRecordTypes[oldType] || protectedRecordTypes[newType] {
		p.logger.Warn("ignoring update on protected record type", "old_type", oldType, "new_type", newType, "name", newEp.DNSName)
		return nil
	}
	if !allowedRecordTypes[newType] {
		return fmt.Errorf("unsupported record type %q for %s", newType, newEp.DNSName)
	}

	oldName := normalizeDNSName(oldEp.DNSName)
	newName := normalizeDNSName(newEp.DNSName)
	if !p.isDomainAllowed(newName) {
		return nil
	}

	zone := findZoneForName(zones, newName)
	oldZone := findZoneForName(zones, oldName)
	if zone == nil || oldZone == nil || zone.ID != oldZone.ID {
		if err := p.applyDelete(ctx, zones, getRecords, zoneCache, oldEp); err != nil {
			return err
		}
		return p.applyCreate(ctx, zones, getRecords, zoneCache, newEp)
	}

	if newType == "CNAME" && newName == zone.Domain {
		return fmt.Errorf("CNAME record cannot be updated at zone apex %s", zone.Domain)
	}

	ttl := p.defaultTTL
	if newEp.RecordTTL > 0 {
		ttl = config.ClampTTL(int(newEp.RecordTTL))
	}

	// Single-target replacement within the same zone uses PATCH (and stores the new record ID).
	if len(oldEp.Targets) == 1 && len(newEp.Targets) == 1 {
		existing, err := getRecords(zone.ID)
		if err != nil {
			return err
		}
		mut, err := buildMutation(newName, newType, newEp.Targets[0], ttl)
		if err != nil {
			return fmt.Errorf("invalid update target for %s %s: %w", newType, newName, err)
		}
		idx := findMatchingRecordIndex(existing, zone.Domain, oldName, oldType, oldEp.Targets[0])
		if idx >= 0 {
			rec := existing[idx]
			if p.dryRun {
				p.logger.Info("dry-run update record", "zone", zone.Domain, "record_id", rec.ID, "name", newName, "type", newType, "ttl", ttl)
				return nil
			}
			updated, err := p.api.UpdateDNSRecord(ctx, zone.ID, rec.ID, mut)
			if err != nil {
				return fmt.Errorf("update %s %s (id=%d): %w", newType, newName, rec.ID, err)
			}
			if updated != nil && updated.ID > 0 {
				// VPS4You API v2 deletes+recreates on PATCH and returns a new ID.
				existing[idx] = normalizeCachedRecord(*updated, mut)
				zoneCache[zone.ID] = existing
			} else {
				delete(zoneCache, zone.ID)
			}
			return nil
		}
		return p.applyCreate(ctx, zones, getRecords, zoneCache, newEp)
	}

	// Same-zone, same-name, same-type non-CNAME multi-target update:
	// create new targets first, PATCH unchanged targets only when TTL changed, then delete removed targets.
	// This avoids DNS outages if a later API call fails partway through.
	if oldName == newName && oldType == newType && newType != "CNAME" {
		existing, err := getRecords(zone.ID)
		if err != nil {
			return err
		}
		newTargetSet := make(map[string]bool, len(newEp.Targets))
		for _, rawTarget := range newEp.Targets {
			nt := normalizeTarget(newType, rawTarget)
			newTargetSet[nt] = true
			mut, err := buildMutation(newName, newType, rawTarget, ttl)
			if err != nil {
				return &ValidationError{Message: fmt.Sprintf("invalid update target for %s %s: %s", newType, newName, err.Error())}
			}
			idx := findMatchingRecordIndex(existing, zone.Domain, newName, newType, rawTarget)
			if idx >= 0 {
				if config.ClampTTL(existing[idx].TTL) != ttl {
					rec := existing[idx]
					if p.dryRun {
						p.logger.Info("dry-run update record", "zone", zone.Domain, "record_id", rec.ID, "name", newName, "type", newType, "ttl", ttl)
						continue
					}
					updated, err := p.api.UpdateDNSRecord(ctx, zone.ID, rec.ID, mut)
					if err != nil {
						return fmt.Errorf("update %s %s (id=%d): %w", newType, newName, rec.ID, err)
					}
					if updated != nil && updated.ID > 0 {
						existing[idx] = normalizeCachedRecord(*updated, mut)
						zoneCache[zone.ID] = existing
					} else {
						delete(zoneCache, zone.ID)
						existing, err = getRecords(zone.ID)
						if err != nil {
							return err
						}
					}
				}
				continue
			}
			if p.dryRun {
				p.logger.Info("dry-run create record", "zone", zone.Domain, "name", newName, "type", newType, "ttl", ttl)
				continue
			}
			created, err := p.api.CreateDNSRecord(ctx, zone.ID, mut)
			if err != nil {
				return fmt.Errorf("create %s %s: %w", newType, newName, err)
			}
			if created != nil && created.ID > 0 {
				existing = append(existing, normalizeCachedRecord(*created, mut))
				zoneCache[zone.ID] = existing
			} else {
				delete(zoneCache, zone.ID)
				existing, err = getRecords(zone.ID)
				if err != nil {
					return err
				}
			}
		}

		var removedTargets []string
		for _, oldTarget := range oldEp.Targets {
			if !newTargetSet[normalizeTarget(oldType, oldTarget)] {
				removedTargets = append(removedTargets, oldTarget)
			}
		}
		if len(removedTargets) > 0 {
			delEp := &Endpoint{DNSName: oldEp.DNSName, RecordType: oldEp.RecordType, Targets: removedTargets}
			if err := p.applyDelete(ctx, zones, getRecords, zoneCache, delEp); err != nil {
				return err
			}
		}
		return nil
	}

	// Cross-type or CNAME multi-target update: validate already ran in preValidateChanges.
	if err := p.applyDelete(ctx, zones, getRecords, zoneCache, oldEp); err != nil {
		return err
	}
	return p.applyCreate(ctx, zones, getRecords, zoneCache, newEp)
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isValidHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(strings.TrimRight(h, ".")); err == nil {
		return false
	}
	return hostnameRegexp.MatchString(h)
}

func buildMutation(name, recType, rawTarget string, ttl int) (vps4you.RecordMutation, error) {
	if containsControlChar(name) || containsControlChar(rawTarget) {
		return vps4you.RecordMutation{}, errors.New("DNS record name and data must not contain control characters")
	}
	t := normalizeTarget(recType, rawTarget)
	if t == "" {
		return vps4you.RecordMutation{}, errors.New("target must not be empty")
	}
	if len(t) > 4096 {
		return vps4you.RecordMutation{}, errors.New("target exceeds maximum length of 4096 bytes")
	}
	mut := vps4you.RecordMutation{
		Name: name,
		Type: recType,
		Data: t,
		TTL:  config.ClampTTL(ttl),
	}
	switch recType {
	case "A":
		addr, err := netip.ParseAddr(t)
		if err != nil || !addr.Is4() {
			return vps4you.RecordMutation{}, fmt.Errorf("A target %q must be a valid IPv4 address", rawTarget)
		}
	case "AAAA":
		addr, err := netip.ParseAddr(t)
		if err != nil || !addr.Is6() {
			return vps4you.RecordMutation{}, fmt.Errorf("AAAA target %q must be a valid IPv6 address", rawTarget)
		}
	case "MX":
		fields := strings.Fields(t)
		if len(fields) == 2 {
			prio, err := strconv.Atoi(fields[0])
			if err != nil || prio < 0 || prio > 65535 {
				return vps4you.RecordMutation{}, fmt.Errorf("invalid MX priority %q", fields[0])
			}
			host := strings.TrimRight(fields[1], ".")
			if !isValidHostname(host) {
				return vps4you.RecordMutation{}, fmt.Errorf("invalid MX hostname %q", fields[1])
			}
			mut.Prio = &prio
			mut.Data = host
		} else if len(fields) == 1 {
			host := strings.TrimRight(fields[0], ".")
			if !isValidHostname(host) {
				return vps4you.RecordMutation{}, fmt.Errorf("invalid MX hostname %q", fields[0])
			}
			prio := 10
			mut.Prio = &prio
			mut.Data = host
		} else {
			return vps4you.RecordMutation{}, fmt.Errorf("invalid MX target %q", rawTarget)
		}
	case "SRV":
		fields := strings.Fields(t)
		if len(fields) != 4 {
			return vps4you.RecordMutation{}, fmt.Errorf("SRV target must be '<prio> <weight> <port> <target>', got %q", rawTarget)
		}
		prio, err1 := strconv.Atoi(fields[0])
		weight, err2 := strconv.Atoi(fields[1])
		port, err3 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil || err3 != nil || prio < 0 || prio > 65535 || weight < 0 || weight > 65535 || port < 0 || port > 65535 {
			return vps4you.RecordMutation{}, fmt.Errorf("invalid SRV numeric fields in %q", rawTarget)
		}
		host := strings.TrimRight(fields[3], ".")
		if !isValidHostname(host) {
			return vps4you.RecordMutation{}, fmt.Errorf("invalid SRV target hostname %q", fields[3])
		}
		mut.Prio = &prio
		mut.Weight = &weight
		mut.Port = &port
		mut.Data = host
	case "TXT":
		data := unquoteTXT(rawTarget)
		if data == "" || len(data) > 4096 {
			return vps4you.RecordMutation{}, errors.New("TXT record data must be between 1 and 4096 bytes")
		}
		mut.Data = data
	case "CNAME":
		host := strings.TrimRight(t, ".")
		if !isValidHostname(host) {
			return vps4you.RecordMutation{}, fmt.Errorf("CNAME target %q must be a valid hostname", rawTarget)
		}
		mut.Data = host
	case "ALIAS", "PTR", "DNAME":
		mut.Data = strings.TrimRight(t, ".")
	}
	return mut, nil
}

func formatTarget(recType, data string, prio *int) string {
	d := strings.TrimSpace(data)
	if d == "" {
		return ""
	}
	switch recType {
	case "MX":
		p := 0
		if prio != nil {
			p = *prio
		}
		return normalizeTarget(recType, fmt.Sprintf("%d %s", p, d))
	case "SRV":
		if prio != nil && len(strings.Fields(d)) == 3 {
			return normalizeTarget(recType, fmt.Sprintf("%d %s", *prio, d))
		}
		return normalizeTarget(recType, d)
	case "TXT":
		return unquoteTXT(d)
	default:
		return normalizeTarget(recType, d)
	}
}

func findMatchingRecordIndex(records []vps4you.DNSRecord, zoneDomain, name, recType, rawTarget string) int {
	normName := normalizeDNSName(name)
	wantTarget := normalizeTarget(recType, rawTarget)
	for i, rec := range records {
		if !strings.EqualFold(strings.TrimSpace(rec.Type), recType) {
			continue
		}
		if resolveRecordFQDN(rec.Name, zoneDomain) != normName {
			continue
		}
		gotTarget := normalizeTarget(recType, formatTarget(recType, rec.Data, rec.Prio))
		if gotTarget == wantTarget {
			return i
		}
	}
	return -1
}

func normalizeTarget(recType, raw string) string {
	t := strings.TrimSpace(raw)
	switch recType {
	case "TXT":
		return unquoteTXT(t)
	case "CNAME", "ALIAS", "PTR", "DNAME":
		return strings.ToLower(strings.TrimRight(t, "."))
	case "MX":
		fields := strings.Fields(t)
		if len(fields) == 2 {
			return fields[0] + " " + strings.ToLower(strings.TrimRight(fields[1], "."))
		}
		if len(fields) == 1 {
			return "10 " + strings.ToLower(strings.TrimRight(fields[0], "."))
		}
		return strings.ToLower(strings.TrimRight(t, "."))
	case "SRV":
		fields := strings.Fields(t)
		if len(fields) == 4 {
			return fields[0] + " " + fields[1] + " " + fields[2] + " " + strings.ToLower(strings.TrimRight(fields[3], "."))
		}
		return strings.ToLower(t)
	default:
		return t
	}
}

func normalizeDNSName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.TrimRight(s, ".")
	s = strings.TrimPrefix(s, ".")
	for strings.HasPrefix(s, "@.") {
		s = strings.TrimPrefix(s[2:], ".")
	}
	if s == "@" {
		return ""
	}
	return idnaToASCII(s)
}

// idnaToASCII converts precomposed lowercase Unicode DNS labels to RFC 3492 Punycode
// (xn--...) using only the Go standard library.
func idnaToASCII(domain string) string {
	if isASCII(domain) {
		return domain
	}
	labels := strings.Split(domain, ".")
	for i, label := range labels {
		if label == "" || label == "*" || label == "@" || strings.HasPrefix(label, "_") || isASCII(label) {
			continue
		}
		if encoded, err := encodePunycode(label); err == nil {
			labels[i] = "xn--" + encoded
		}
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func encodePunycode(label string) (string, error) {
	const (
		base        = 36
		tMin        = 1
		tMax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 0x80
	)
	runes := []rune(label)
	var out strings.Builder
	b := 0
	for _, r := range runes {
		if r < initialN {
			out.WriteByte(byte(r))
			b++
		}
	}
	h := b
	if b > 0 {
		out.WriteByte('-')
	}
	n := initialN
	delta := 0
	bias := initialBias

	for h < len(runes) {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if m-n > (int(^uint(0)>>1)-delta)/(h+1) {
			return "", errors.New("punycode overflow")
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
				if delta < 0 {
					return "", errors.New("punycode overflow")
				}
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tMin {
						t = tMin
					} else if t > tMax {
						t = tMax
					}
					if q < t {
						break
					}
					out.WriteByte(punycodeDigit(t + (q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out.WriteByte(punycodeDigit(q))
				d := delta
				if h == b {
					d /= damp
				} else {
					d /= 2
				}
				d += d / (h + 1)
				k := 0
				for d > ((base-tMin)*tMax)/2 {
					d /= base - tMin
					k += base
				}
				bias = k + (((base - tMin + 1) * d) / (d + skew))
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}

func punycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func resolveRecordFQDN(recordName, zoneDomain string) string {
	zone := normalizeDNSName(zoneDomain)
	name := normalizeDNSName(recordName)
	if name == "" {
		return zone
	}
	if zone == "" || name == zone || strings.HasSuffix(name, "."+zone) {
		return name
	}
	return name + "." + zone
}

func unquoteTXT(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}

func normalizeList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		if n := normalizeDNSName(it); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
