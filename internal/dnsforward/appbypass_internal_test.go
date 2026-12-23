package dnsforward

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseProcNetUID_IPv4AndIPv6(t *testing.T) {
	ip4 := netip.MustParseAddr("192.168.1.100")
	ip4Hex := formatProcNetIP(ip4, false)
	procV4 := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		fmt.Sprintf("  10: 00000000:C000 00000000:0000 07 00000000:00000000 00:00000000 00000000 10111 0 12345 2 0 0"),
		fmt.Sprintf("  11: %s:C000 050505DF:0035 01 00000000:00000000 00:00000000 00000000 10245 0 12346 2 0 0", ip4Hex),
		fmt.Sprintf("  12: %s:C001 050505DF:01BB 01 00000000:00000000 00:00000000 00000000 10999 0 12347 2 0 0", ip4Hex),
	}, "\n")

	uid, ok := parseProcNetUID(strings.NewReader(procV4), ip4, 0xC000, false)
	require.True(t, ok)
	assert.Equal(t, uint32(10245), uid)

	// Non-DNS remote port (0x01BB = 443) must not match.
	_, ok = parseProcNetUID(strings.NewReader(procV4), ip4, 0xC001, false)
	assert.False(t, ok)

	// Ambiguous multi-UID match on exact IP:port must fail closed.
	procAmbiguous := procV4 + "\n" +
		fmt.Sprintf("  13: %s:C000 060606DF:0035 01 00000000:00000000 00:00000000 00000000 10300 0 12348 2 0 0", ip4Hex)
	_, ok = parseProcNetUID(strings.NewReader(procAmbiguous), ip4, 0xC000, false)
	assert.False(t, ok)

	// IPv6 exact match.
	ip6 := netip.MustParseAddr("2409:8a00::1234")
	ip6Hex := formatProcNetIP(ip6, true)
	procV6 := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		fmt.Sprintf("   1: %s:D123 00000000000000000000000000000000:0035 01 00000000:00000000 00:00000000 00000000 99910245 0 22222", ip6Hex),
	}, "\n")
	uid6, ok6 := parseProcNetUID(strings.NewReader(procV6), ip6, 0xD123, true)
	require.True(t, ok6)
	assert.Equal(t, uint32(99910245), uid6)
}

func TestAppBypass_LoadAndZeroTTLs(t *testing.T) {
	dir := t.TempDir()
	uidFile := filepath.Join(dir, "app-allow-uids.txt")
	require.NoError(t, os.WriteFile(uidFile, []byte("# comment\n10245\n99910245\n0\ninvalid\n"), 0o600))

	b := &appBypass{
		uidsPath: uidFile,
		lookupUID: func(_ proxy.Proto, addr netip.AddrPort) (uint32, bool) {
			if addr.Port() == 50000 {
				return 99910245, true
			}
			return 10300, true
		},
	}
	b.refreshNow()

	assert.True(t, b.HasUIDs())
	assert.True(t, b.IsBypassed(&proxy.DNSContext{
		Proto: proxy.ProtoUDP,
		Addr:  netip.MustParseAddrPort("127.0.0.1:50000"),
	}))
	assert.False(t, b.IsBypassed(&proxy.DNSContext{
		Proto: proxy.ProtoUDP,
		Addr:  netip.MustParseAddrPort("127.0.0.1:50001"),
	}))

	// Clearing the file resets HasUIDs to false.
	require.NoError(t, os.WriteFile(uidFile, nil, 0o600))
	b.refreshNow()
	assert.False(t, b.HasUIDs())

	// Verify zeroResponseTTLs zeroes A & SOA TTLs while leaving EDNS0 OPT intact.
	msg := new(dns.Msg)
	msg.SetQuestion("ad.example.com.", dns.TypeA)
	msg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "ad.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(1, 2, 3, 4),
		},
	}
	msg.Ns = []dns.RR{
		&dns.SOA{
			Hdr:    dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
			Minttl: 30,
		},
	}
	opt := new(dns.OPT)
	opt.Hdr.Name = "."
	opt.Hdr.Rrtype = dns.TypeOPT
	opt.SetUDPSize(1232)
	opt.SetDo()
	origOPTTTL := opt.Hdr.Ttl
	msg.Extra = []dns.RR{opt}

	zeroResponseTTLs(msg)
	assert.Equal(t, uint32(0), msg.Answer[0].Header().Ttl)
	assert.Equal(t, uint32(0), msg.Ns[0].Header().Ttl)
	assert.Equal(t, uint32(0), msg.Ns[0].(*dns.SOA).Minttl)
	assert.Equal(t, origOPTTTL, msg.Extra[0].Header().Ttl)
}
