package discover

import (
	"net"
	"net/netip"
)

// DetectSubnets returns the RFC1918 IPv4 prefixes of this machine's
// interfaces, narrowed to at most /22 so a sweep stays bounded.
func DetectSubnets() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip4)
			if !ok || !addr.IsPrivate() {
				continue
			}
			bits, _ := ipnet.Mask.Size()
			if bits < 22 {
				bits = 22 // cap sweep size at 1024 hosts
			}
			p, err := addr.Prefix(bits)
			if err != nil || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// ExpandPrefix lists host addresses in an IPv4 prefix, excluding the
// network and broadcast addresses for prefixes shorter than /31.
func ExpandPrefix(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	first := p.Masked().Addr()
	addr := first
	for p.Contains(addr) {
		out = append(out, addr)
		addr = addr.Next()
	}
	if p.Bits() < 31 && len(out) >= 2 {
		out = out[1 : len(out)-1]
	}
	return out
}
