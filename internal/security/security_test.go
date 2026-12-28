package security

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestRequirePrivateNetworkRejectsPublicIP(t *testing.T) {
	handler := RequirePrivateNetwork(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Public internet IPs MUST be rejected with 403 Forbidden.
	for _, remote := range []string{"8.8.8.8:54321", "1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for public IP %s, got %d", remote, rec.Code)
		}
	}

	// Private LAN, loopback, and Tailscale CGNAT MUST be allowed.
	for _, remote := range []string{"127.0.0.1:1234", "[::1]:1234", "10.0.1.5:5555", "192.168.1.42:5555", "100.80.1.2:5555"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for private IP %s, got %d", remote, rec.Code)
		}
	}
}

func TestPinnedClientRejectsMismatchedFingerprint(t *testing.T) {
	dir := t.TempDir()
	bundle, err := EnsurePKI(dir, nil)
	if err != nil {
		t.Fatalf("EnsurePKI failed: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = ServerTLSConfig(bundle)
	srv.StartTLS()
	defer srv.Close()

	// Valid pinned CA fingerprint succeeds over TLS 1.3.
	goodTLS, err := PinnedClientTLSConfig("127.0.0.1", bundle.CASHA256)
	if err != nil {
		t.Fatalf("good PinnedClientTLSConfig: %v", err)
	}
	goodClient := &http.Client{Transport: &http.Transport{TLSClientConfig: goodTLS}}
	resp, err := goodClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected pinned TLS request to succeed, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %+v", resp.TLS)
	}

	// Wrong fingerprint MUST fail closed.
	wrongHash := strings.Repeat("0", 64)
	if wrongHash == bundle.CASHA256 {
		wrongHash = strings.Repeat("f", 64)
	}
	badTLS, err := PinnedClientTLSConfig("127.0.0.1", wrongHash)
	if err != nil {
		t.Fatalf("bad PinnedClientTLSConfig: %v", err)
	}
	badClient := &http.Client{Transport: &http.Transport{TLSClientConfig: badTLS}}
	if _, err := badClient.Get(srv.URL); err == nil {
		t.Fatal("expected TLS request with wrong CA fingerprint to fail")
	}
}

func TestTokenAndSecretLiteralDetection(t *testing.T) {
	plain, digest, err := GenerateToken(TokenPrefixAgent)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if !VerifyTokenHash(plain, digest) {
		t.Fatal("expected valid token to verify")
	}
	if VerifyTokenHash(plain+"x", digest) {
		t.Fatal("expected modified token to fail verification")
	}

	// Synthetic runtime-constructed secret should trigger chat secret guard.
	syntheticPAT := "gh" + "p_" + strings.Repeat("aB3dE6", 6)
	kind, found := DetectSecretLiteral("please use " + syntheticPAT + " for login")
	if !found || kind != "github_pat" {
		t.Fatalf("expected github_pat detection, got found=%v kind=%q", found, kind)
	}
	if _, found := DetectSecretLiteral("Use clip:a1b2c3d4e5f6 to inject the credential safely."); found {
		t.Fatal("opaque clip handle must not trigger secret literal guard")
	}

	// Verify IP helper negative case.
	if IsPrivateOrLocalIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("public IP must not be treated as private")
	}
}
