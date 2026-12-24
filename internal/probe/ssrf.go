package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var errTargetUnreachable = errors.New("target unreachable")

// ResolvedTarget holds the canonicalized target URL and the single pinned IP
// resolved at startup to prevent DNS rebinding and SSRF.
type ResolvedTarget struct {
	URL        *url.URL
	Hostname   string
	Port       string
	PinnedIP   net.IP
	IsLoopback bool
}

var blockedCIDRs = mustParseCIDRs([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

func mustParseCIDRs(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func isLoopbackIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback()
}

func isPrivateOrBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, p := range blockedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateAndResolveTarget parses rawURL, resolves DNS once, validates the
// resolved IP(s) against SSRF rules, and returns a ResolvedTarget with a
// single pinned IP.
func ValidateAndResolveTarget(ctx context.Context, rawURL string, allowPrivateIP, local bool) (*ResolvedTarget, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", rawURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported target URL scheme %q: only http and https are allowed", u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("target URL must not contain embedded userinfo/passwords; supply tokens via %s / %s env vars", EnvProbeTokenA, EnvProbeTokenB)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("target URL %q is missing a host", rawURL)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return nil, fmt.Errorf("target port must be between 1 and 65535, got %q", port)
	}

	var ips []net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ips = []net.IP{parsed}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("%w: resolving target host %q: %w", errTargetUnreachable, host, err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no IP addresses resolved for host %q", errTargetUnreachable, host)
	}

	// Validate every resolved IP before pinning the first one so dual-homed
	// or rebinding-prone records pointing at private/metadata ranges are rejected.
	for _, ip := range ips {
		if err := checkIPAllowed(ip, allowPrivateIP, local); err != nil {
			return nil, err
		}
	}

	pinned := ips[0]
	return &ResolvedTarget{
		URL:        u,
		Hostname:   host,
		Port:       port,
		PinnedIP:   pinned,
		IsLoopback: isLoopbackIP(pinned),
	}, nil
}

func checkIPAllowed(ip net.IP, allowPrivateIP, local bool) error {
	if isLoopbackIP(ip) {
		if local || allowPrivateIP {
			return nil
		}
		return fmt.Errorf("refusing to probe loopback IP %s without --local or --allow-private-ip", ip.String())
	}
	if isPrivateOrBlockedIP(ip) {
		if allowPrivateIP {
			return nil
		}
		return fmt.Errorf("refusing to probe private/link-local/metadata IP %s without --allow-private-ip", ip.String())
	}
	return nil
}
