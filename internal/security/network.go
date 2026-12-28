package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// cgnatPrefix is RFC 6598 (100.64.0.0/10), used by Tailscale and WireGuard private mesh networks.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsPrivateOrLocalIP enforces the "no public internet ever" invariant.
// Allowed: loopback, RFC 1918, RFC 4193 ULA, link-local unicast, and RFC 6598 CGNAT.
func IsPrivateOrLocalIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		cgnatPrefix.Contains(addr)
}

// ValidatePrivateBindAddress verifies a Hub bind address is loopback, wildcard LAN, or a private IP.
func ValidatePrivateBindAddress(bindAddr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil || port == "" {
		return fmt.Errorf("bind address must be host:port, got %q", bindAddr)
	}
	if host == "" || host == "0.0.0.0" || host == "::" || strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("bind host must be a private IP, loopback, or wildcard, got %q", host)
	}
	if !IsPrivateOrLocalIP(ip) {
		return fmt.Errorf("public IP %s is forbidden by no-public-internet policy", ip)
	}
	return nil
}

// ValidatePrivateTargetHost rejects public-routable IP literals on client Hub URLs.
// Local/LAN hostnames (without public IP literals) remain permitted for mDNS/local DNS.
func ValidatePrivateTargetHost(host string) error {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return errors.New("empty host")
	}
	if strings.EqualFold(trimmed, "localhost") {
		return nil
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if !IsPrivateOrLocalIP(ip) {
			return fmt.Errorf("public IP %s is forbidden by no-public-internet policy", ip)
		}
		return nil
	}
	return nil
}

// ExtractRemoteIP parses the client TCP peer IP from http.Request.RemoteAddr.
func ExtractRemoteIP(remoteAddr string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		if ip, parseErr := netip.ParseAddr(strings.TrimSpace(remoteAddr)); parseErr == nil {
			return ip.Unmap(), nil
		}
		return netip.Addr{}, fmt.Errorf("parse remote addr %q: %w", remoteAddr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse remote IP %q: %w", host, err)
	}
	return ip.Unmap(), nil
}

// RequirePrivateNetwork rejects any HTTP or WebSocket request originating from a public IP.
func RequirePrivateNetwork(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, err := ExtractRemoteIP(r.RemoteAddr)
		if err != nil {
			writeNetworkError(w, http.StatusForbidden, "unrecognized client network address")
			return
		}
		if !IsPrivateOrLocalIP(ip) {
			writeNetworkError(w, http.StatusForbidden, "public internet access is forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeNetworkError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// LocalPrivateIPs discovers all active private/loopback IP addresses on this host for TLS SANs.
func LocalPrivateIPs() []net.IP {
	seen := make(map[string]struct{})
	out := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seen["127.0.0.1"] = struct{}{}
	seen["::1"] = struct{}{}

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		parsed, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		if !IsPrivateOrLocalIP(parsed) {
			continue
		}
		key := parsed.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, net.ParseIP(key))
	}
	return out
}
