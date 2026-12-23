//go:build !linux

package dnsforward

import (
	"net/netip"

	"github.com/AdguardTeam/dnsproxy/proxy"
)

func defaultAppAllowUIDsPath() string {
	return ""
}

func defaultLookupSocketUID(_ proxy.Proto, _ netip.AddrPort) (uid uint32, ok bool) {
	return 0, false
}
