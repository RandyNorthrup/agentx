package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedUIHandlerEnforcesStrictOfflineCSP(t *testing.T) {
	h := Handler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for embedded UI root, got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing strict offline CSP header: %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "AgentX") {
		t.Fatalf("expected embedded index.html to render AgentX title")
	}

	// SPA fallback route serves index.html with same strict CSP.
	reqSPA := httptest.NewRequest(http.MethodGet, "/projects/billing", nil)
	recSPA := httptest.NewRecorder()
	h.ServeHTTP(recSPA, reqSPA)
	if recSPA.Code != http.StatusOK || recSPA.Header().Get("Content-Security-Policy") != ContentSecurityPolicy {
		t.Fatalf("SPA fallback failed: status=%d csp=%q", recSPA.Code, recSPA.Header().Get("Content-Security-Policy"))
	}
}
