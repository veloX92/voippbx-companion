package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	docV4A      = netip.MustParsePrefix("192.0.2.0/24")
	docV4B      = netip.MustParsePrefix("198.51.100.0/24")
	docV4C      = netip.MustParsePrefix("203.0.113.0/24")
	benchV4     = netip.MustParsePrefix("198.18.0.0/15")
	docV6       = netip.MustParsePrefix("2001:db8::/32")
)

// Guard prevents SSRF by ensuring all dialed SIP targets resolve exclusively to
// public global unicast IP addresses and dialing the validated IP directly.
type Guard struct {
	AllowPrivate bool // Only for local unit tests.
	Resolver     *net.Resolver
}

func (g Guard) IsPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if cgnatPrefix.Contains(addr) || docV4A.Contains(addr) || docV4B.Contains(addr) ||
		docV4C.Contains(addr) || benchV4.Contains(addr) || docV6.Contains(addr) {
		return false
	}
	return true
}

func (g Guard) Resolve(ctx context.Context, address string) (string, string, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return "", "", errors.New("invalid host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", errors.New("invalid port")
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !g.AllowPrivate && !g.IsPublicIP(ip) {
			return "", "", errors.New("private or non-public SIP address is not allowed")
		}
		return net.JoinHostPort(ip.Unmap().String(), portStr), host, nil
	}
	resolver := g.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", "", errors.New("could not resolve SIP host")
	}
	var chosen netip.Addr
	for _, ip := range ips {
		if !g.AllowPrivate && !g.IsPublicIP(ip) {
			return "", "", errors.New("SIP host resolves to a private or non-public address")
		}
		if !chosen.IsValid() {
			chosen = ip.Unmap()
		}
	}
	return net.JoinHostPort(chosen.String(), portStr), host, nil
}

func (g Guard) Dial(ctx context.Context, transport, address, tlsServerName, fallbackDomain string) (net.Conn, error) {
	resolved, origHost, err := g.Resolve(ctx, address)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 25 * time.Second}
	switch transport {
	case "udp", "tcp":
		return dialer.DialContext(ctx, transport, resolved)
	case "tls":
		serverName := tlsServerName
		if serverName == "" {
			if net.ParseIP(strings.Trim(origHost, "[]")) == nil {
				serverName = origHost
			} else {
				serverName = strings.Trim(fallbackDomain, "[]")
			}
		}
		tlsDialer := tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12},
		}
		return tlsDialer.DialContext(ctx, "tcp", resolved)
	default:
		return nil, errors.New("invalid SIP transport")
	}
}
