package util

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

type allowedPrivateHostsCtxKey struct{}

// WithAllowedPrivateHosts attaches an explicit admin-configured allowlist of private hosts
// (exact hostname, IP, or CIDR) to ctx for dial-time and redirect SSRF checks.
func WithAllowedPrivateHosts(ctx context.Context, allowed []string) context.Context {
	if len(allowed) == 0 {
		return ctx
	}
	cp := make([]string, len(allowed))
	copy(cp, allowed)
	return context.WithValue(ctx, allowedPrivateHostsCtxKey{}, cp)
}

func allowedPrivateHostsFromContext(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(allowedPrivateHostsCtxKey{}).([]string)
	return v
}

// IsAllowedPrivateIP reports whether ip matches an IP or CIDR entry in allowed.
// Cloud metadata endpoints are never allowed via private host allowlists.
func IsAllowedPrivateIP(ip net.IP, allowed []string) bool {
	if ip == nil || IsCloudMetadataIP(ip) {
		return false
	}
	for _, entry := range allowed {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if allowedIP := net.ParseIP(entry); allowedIP != nil {
			if allowedIP.Equal(ip) {
				return true
			}
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func isAllowedPrivateHostName(host string, allowed []string) bool {
	h := strings.TrimSpace(strings.ToLower(strings.TrimSuffix(host, ".")))
	if h == "" || h == "metadata.google.internal" {
		return false
	}
	for _, entry := range allowed {
		e := strings.TrimSpace(strings.ToLower(strings.TrimSuffix(entry, ".")))
		if e != "" && e == h {
			return true
		}
	}
	return false
}

// IsBlockedSSRFIP reports whether ip belongs to loopback, private, link-local,
// cloud metadata (169.254.0.0/16), CGNAT (100.64.0.0/10), unspecified (0.0.0.0/8),
// multicast, or reserved address space.
func IsBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return true
		}
		// 0.0.0.0/8 (routes to loopback on Linux)
		if ip[0] == 0 {
			return true
		}
		// 100.64.0.0/10 (Carrier-Grade NAT / Tailscale / internal cloud)
		if ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127 {
			return true
		}
		// 169.254.0.0/16 (Link-local / Cloud IMDS)
		if ip[0] == 169 && ip[1] == 254 {
			return true
		}
		// 192.0.0.0/24 (IETF protocol assignments)
		if ip[0] == 192 && ip[1] == 0 && ip[2] == 0 {
			return true
		}
		// 198.18.0.0/15 (Benchmarking)
		if ip[0] == 198 && (ip[1] == 18 || ip[1] == 19) {
			return true
		}
		// 240.0.0.0/4 (Reserved / Broadcast)
		if ip[0] >= 240 {
			return true
		}
		return false
	}

	// IPv6 checks
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if len(ip) == net.IPv6len {
		// fc00::/7 (Unique Local Address)
		if (ip[0] & 0xfe) == 0xfc {
			return true
		}
		// fe80::/10 (Link-Local)
		if ip[0] == 0xfe && (ip[1]&0xc0) == 0x80 {
			return true
		}
		// 64:ff9b::/96 (NAT64 well-known prefix, may embed private IPv4)
		if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
			embedded := net.IP(ip[12:16])
			if IsBlockedSSRFIP(embedded) {
				return true
			}
		}
	}
	return false
}

// IsCloudMetadataIP reports whether ip points to cloud instance metadata endpoints (e.g. OCI/AWS/GCP/Alibaba IMDS).
func IsCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
		// Alibaba Cloud metadata endpoint 100.100.100.200
		if v4[0] == 100 && v4[1] == 100 && v4[2] == 100 && v4[3] == 200 {
			return true
		}
		return false
	}
	// AWS/cloud IPv6 IMDS fd00:ec2::254
	return ip.Equal(net.ParseIP("fd00:ec2::254"))
}

// ValidateNotCloudMetadataHost rejects hostnames or IPs resolving to cloud metadata ranges.
func ValidateNotCloudMetadataHost(host string) error {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return nil
	}
	if h == "metadata.google.internal" || h == "metadata" {
		return fmt.Errorf("cloud metadata host is not allowed")
	}
	if ip := net.ParseIP(h); ip != nil {
		if IsCloudMetadataIP(ip) {
			return fmt.Errorf("cloud metadata IP address is not allowed")
		}
		return nil
	}
	ips, err := net.LookupIP(h)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if IsCloudMetadataIP(ip) {
			return fmt.Errorf("host resolves to cloud metadata IP address")
		}
	}
	return nil
}

// ValidateOutboundHost validates that a hostname/IP does not target local, private, or cloud metadata networks.
// Fails closed when DNS resolution fails.
func ValidateOutboundHost(host string) error {
	return ValidateOutboundHostWithAllowed(host, nil)
}

// ValidateOutboundHostWithAllowed validates host against SSRF rules while allowing
// explicit admin-configured private hostnames, IPs, or CIDRs (cloud metadata is always blocked).
func ValidateOutboundHostWithAllowed(host string, allowedPrivateHosts []string) error {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return fmt.Errorf("empty host")
	}
	if h == "metadata.google.internal" {
		return fmt.Errorf("cloud metadata host is not allowed: %s", host)
	}
	if isAllowedPrivateHostName(h, allowedPrivateHosts) {
		if ip := net.ParseIP(h); ip != nil && IsCloudMetadataIP(ip) {
			return fmt.Errorf("cloud metadata IP address is not allowed: %s", host)
		}
		if ips, err := net.LookupIP(h); err == nil {
			for _, ip := range ips {
				if IsCloudMetadataIP(ip) {
					return fmt.Errorf("host resolves to cloud metadata IP address: %s", host)
				}
			}
		}
		return nil
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return fmt.Errorf("local or internal host is not allowed: %s", host)
	}
	if ip := net.ParseIP(h); ip != nil {
		if IsBlockedSSRFIP(ip) && !IsAllowedPrivateIP(ip, allowedPrivateHosts) {
			return fmt.Errorf("private or local IP address is not allowed: %s", host)
		}
		return nil
	}
	ips, err := net.LookupIP(h)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("failed to resolve host: %s", host)
	}
	for _, ip := range ips {
		if IsBlockedSSRFIP(ip) && !IsAllowedPrivateIP(ip, allowedPrivateHosts) {
			return fmt.Errorf("host resolves to private or local IP address: %s", host)
		}
	}
	return nil
}

// ValidateOutboundURL validates URL scheme and destination host against SSRF rules.
func ValidateOutboundURL(rawURL string, allowedSchemes []string) error {
	return ValidateOutboundURLWithAllowed(rawURL, allowedSchemes, nil)
}

// ValidateOutboundURLWithAllowed validates URL scheme and host against SSRF rules with an optional private host allowlist.
func ValidateOutboundURLWithAllowed(rawURL string, allowedSchemes []string, allowedPrivateHosts []string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fmt.Errorf("empty URL")
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL format")
	}
	scheme := strings.ToLower(u.Scheme)
	allowed := false
	for _, s := range allowedSchemes {
		if scheme == strings.ToLower(s) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("unsupported URL scheme: %s", scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing hostname in URL")
	}
	return ValidateOutboundHostWithAllowed(host, allowedPrivateHosts)
}

// SafeDialControl enforces SSRF IP blocking at TCP connection establishment time,
// preventing DNS rebinding (TOCTOU) and redirect-based SSRF bypasses.
func SafeDialControl(network, address string, c syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid dial address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("non-IP dial address rejected: %s", host)
	}
	if IsBlockedSSRFIP(ip) {
		return fmt.Errorf("connection to private/local/metadata IP blocked: %s", ip.String())
	}
	return nil
}

// NewSafeHTTPTransport returns an *http.Transport that blocks connections to private,
// loopback, link-local, and cloud metadata IP addresses at dial time, while respecting
// any admin-configured private host allowlist attached via WithAllowedPrivateHosts.
func NewSafeHTTPTransport() *http.Transport {
	return &http.Transport{
		// Explicitly disable environment proxies so dial-time SSRF checks cannot be bypassed via a local/internal proxy
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			allowed := allowedPrivateHostsFromContext(ctx)
			dialHost, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address: %w", err)
			}
			hostExplicitlyAllowed := isAllowedPrivateHostName(dialHost, allowed)
			dialer := &net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
				Control: func(network, address string, c syscall.RawConn) error {
					ipStr, _, err := net.SplitHostPort(address)
					if err != nil {
						return fmt.Errorf("invalid dial address: %w", err)
					}
					ip := net.ParseIP(ipStr)
					if ip == nil {
						return fmt.Errorf("non-IP dial address rejected: %s", ipStr)
					}
					if IsCloudMetadataIP(ip) {
						return fmt.Errorf("connection to cloud metadata IP blocked: %s", ip.String())
					}
					if IsBlockedSSRFIP(ip) && !hostExplicitlyAllowed && !IsAllowedPrivateIP(ip, allowed) {
						return fmt.Errorf("connection to private/local/metadata IP blocked: %s", ip.String())
					}
					return nil
				},
			}
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// NewSafeHTTPClient returns an *http.Client protected against SSRF and redirect-based SSRF.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewSafeHTTPTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			allowed := allowedPrivateHostsFromContext(req.Context())
			if err := ValidateOutboundURLWithAllowed(req.URL.String(), []string{"http", "https"}, allowed); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
}
