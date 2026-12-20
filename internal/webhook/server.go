package webhook

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/vps4you/external-dns-vps4you/internal/provider"
)

const (
	// MaxBodyBytes limits incoming webhook JSON request bodies to 2 MiB.
	MaxBodyBytes = 2 << 20
	mediaPrefix  = "application/external.dns.webhook+json"
)

// Server implements the Kubernetes external-dns webhook HTTP API.
type Server struct {
	provider *provider.Provider
	logger   *slog.Logger
	mux      *http.ServeMux
}

// NewServer constructs a webhook HTTP Server.
func NewServer(p *provider.Provider, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		provider: p,
		logger:   logger,
		mux:      http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /{$}", s.handleNegotiate)
	s.mux.HandleFunc("GET /records", s.handleGetRecords)
	s.mux.HandleFunc("POST /records", s.handleApplyChanges)
	s.mux.HandleFunc("POST /adjustendpoints", s.handleAdjustEndpoints)
	return s
}

// Handler returns the root HTTP handler for the webhook server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) negotiateAccept(r *http.Request) bool {
	accept := strings.TrimSpace(r.Header.Get("Accept"))
	if accept == "" || strings.Contains(accept, "*/*") {
		return true
	}
	return strings.Contains(strings.ToLower(accept), mediaPrefix)
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", provider.MediaType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		s.logger.Error("failed encoding webhook response", "error", err)
	}
}

func (s *Server) handleNegotiate(w http.ResponseWriter, r *http.Request) {
	if !s.negotiateAccept(r) {
		http.Error(w, "unsupported media type", http.StatusNotAcceptable)
		return
	}
	s.writeJSON(w, http.StatusOK, s.provider.NegotiateDomainFilter())
}

func (s *Server) handleGetRecords(w http.ResponseWriter, r *http.Request) {
	if !s.negotiateAccept(r) {
		http.Error(w, "unsupported media type", http.StatusNotAcceptable)
		return
	}
	records, err := s.provider.Records(r.Context())
	if err != nil {
		s.logger.Error("failed to list DNS records", "error", err)
		http.Error(w, "failed to retrieve DNS records", http.StatusInternalServerError)
		return
	}
	if records == nil {
		records = []*provider.Endpoint{}
	}
	s.writeJSON(w, http.StatusOK, records)
}

func (s *Server) handleApplyChanges(w http.ResponseWriter, r *http.Request) {
	var changes provider.Changes
	if err := decodeStrictJSON(w, r, &changes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request payload", http.StatusBadRequest)
		return
	}
	if err := s.provider.ApplyChanges(r.Context(), &changes); err != nil {
		var valErr *provider.ValidationError
		if errors.As(err, &valErr) {
			s.logger.Warn("rejected invalid DNS changes", "error", valErr)
			http.Error(w, valErr.Message, http.StatusBadRequest)
			return
		}
		s.logger.Error("failed to apply DNS changes", "error", err)
		http.Error(w, "failed to apply DNS changes", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdjustEndpoints(w http.ResponseWriter, r *http.Request) {
	if !s.negotiateAccept(r) {
		http.Error(w, "unsupported media type", http.StatusNotAcceptable)
		return
	}
	var endpoints []*provider.Endpoint
	if err := decodeStrictJSON(w, r, &endpoints); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request payload", http.StatusBadRequest)
		return
	}
	adjusted := s.provider.AdjustEndpoints(endpoints)
	if adjusted == nil {
		adjusted = []*provider.Endpoint{}
	}
	s.writeJSON(w, http.StatusOK, adjusted)
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, out any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	limited := http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	defer limited.Close()
	dec := json.NewDecoder(limited)
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

// NewHealthzHandler serves GET /healthz returning 200 while ready and 503 when draining.
func NewHealthzHandler(draining *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if draining != nil && draining.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("draining\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
