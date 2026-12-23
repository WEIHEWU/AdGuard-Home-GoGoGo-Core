//go:build linux

package dnsforward

import (
	"net/netip"
	"os"

	"github.com/AdguardTeam/dnsproxy/proxy"
)

func defaultAppAllowUIDsPath() string {
	return "/data/adb/agh/app-allow-uids.txt"
}

func defaultLookupSocketUID(proto proxy.Proto, addr netip.AddrPort) (uid uint32, ok bool) {
	ip := addr.Addr().Unmap()
	port := addr.Port()

	v4Path := "/proc/net/udp"
	v6Path := "/proc/net/udp6"
	if proto == proxy.ProtoTCP {
		v4Path = "/proc/net/tcp"
		v6Path = "/proc/net/tcp6"
	}

	if ip.Is4() {
		if u, found := lookupProcNetFile(v4Path, ip, port, false); found {
			return u, true
		}
		// Fallback for dual-stack AF_INET6 sockets communicating over IPv4-mapped addresses.
		return lookupProcNetFile(v6Path, netip.AddrFrom16(ip.As16()), port, true)
	}

	if ip.Is6() {
		return lookupProcNetFile(v6Path, ip, port, true)
	}

	return 0, false
}

func lookupProcNetFile(path string, ip netip.Addr, port uint16, isV6 bool) (uid uint32, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()

	return parseProcNetUID(f, ip, port, isV6)
}
