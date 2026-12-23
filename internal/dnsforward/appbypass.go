package dnsforward

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/miekg/dns"
)

const (
	// envAppAllowUIDsFile optionally overrides the path to the newline-delimited
	// numeric Android UID allowlist file maintained by iptables.sh.
	envAppAllowUIDsFile = "AGH_APP_ALLOW_UIDS_FILE"

	// appBypassStatInterval throttles os.Stat checks on the allowlist file so
	// steady-state DNS queries never perform syscalls on every request.
	appBypassStatInterval = 2 * time.Second

	// maxAppAllowUIDsFileSize caps the allowlist file read to prevent unbounded
	// memory allocation on malformed files.
	maxAppAllowUIDsFileSize = 64 * 1024
)

// appBypass resolves Android per-app DNS allowlist UIDs on demand.  When the
// allowlist file is absent or empty, HasUIDs and IsBypassed execute a single
// lock-free atomic load with zero syscalls and zero allocations.
type appBypass struct {
	uidsPath  string
	lookupUID func(proto proxy.Proto, addr netip.AddrPort) (uint32, bool)

	lastCheckNano atomic.Int64
	uids          atomic.Pointer[map[uint32]struct{}]

	mu          sync.Mutex
	filePresent bool
	lastModNano int64
	lastSize    int64
}

// newAppBypass initializes the on-demand app bypass tracker using either
// AGH_APP_ALLOW_UIDS_FILE or the platform default path.
func newAppBypass() *appBypass {
	path := strings.TrimSpace(os.Getenv(envAppAllowUIDsFile))
	if path == "" {
		path = defaultAppAllowUIDsPath()
	}

	b := &appBypass{
		uidsPath:  path,
		lookupUID: defaultLookupSocketUID,
	}
	b.refreshNow()

	return b
}

// HasUIDs reports whether at least one Android app UID is currently allowlisted.
func (b *appBypass) HasUIDs() bool {
	if b == nil || b.uidsPath == "" {
		return false
	}

	m := b.loadUIDs()

	return m != nil && len(*m) > 0
}

// IsBypassed checks whether the incoming local DNS request belongs to an
// allowlisted Android app UID.  It is intended to be called only when a query
// matches a filtering block rule so normal allowed queries incur zero lookup
// overhead.
func (b *appBypass) IsBypassed(pctx *proxy.DNSContext) bool {
	if b == nil || pctx == nil || b.lookupUID == nil {
		return false
	}

	m := b.loadUIDs()
	if m == nil || len(*m) == 0 {
		return false
	}

	if pctx.Proto != proxy.ProtoUDP && pctx.Proto != proxy.ProtoTCP {
		return false
	}

	addr := pctx.Addr
	if !addr.IsValid() || addr.Port() == 0 {
		return false
	}

	uid, ok := b.lookupUID(pctx.Proto, addr)
	if !ok {
		return false
	}

	_, allowed := (*m)[uid]

	return allowed
}

func (b *appBypass) loadUIDs() *map[uint32]struct{} {
	if b.uidsPath == "" {
		return b.uids.Load()
	}

	now := time.Now().UnixNano()
	prev := b.lastCheckNano.Load()
	if now-prev >= int64(appBypassStatInterval) {
		b.refreshNow()
	}

	return b.uids.Load()
}

func (b *appBypass) refreshNow() {
	if b.uidsPath == "" {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now().UnixNano()
	b.lastCheckNano.Store(now)

	fi, err := os.Stat(b.uidsPath)
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		b.filePresent = false
		b.lastModNano = 0
		b.lastSize = 0
		b.uids.Store(nil)

		return
	}

	modNano := fi.ModTime().UnixNano()
	size := fi.Size()
	if b.filePresent && b.lastModNano == modNano && b.lastSize == size {
		return
	}

	f, err := os.Open(b.uidsPath)
	if err != nil {
		b.filePresent = false
		b.uids.Store(nil)

		return
	}
	defer func() { _ = f.Close() }()

	parsed := parseUIDList(io.LimitReader(f, maxAppAllowUIDsFileSize))
	b.filePresent = true
	b.lastModNano = modNano
	b.lastSize = size
	if len(parsed) == 0 {
		b.uids.Store(nil)
	} else {
		b.uids.Store(&parsed)
	}
}

// parseUIDList reads newline-delimited Android application UIDs (>= 10000).
func parseUIDList(r io.Reader) map[uint32]struct{} {
	res := make(map[uint32]struct{})
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		v, err := strconv.ParseUint(line, 10, 32)
		if err != nil || v < 10000 {
			continue
		}
		res[uint32(v)] = struct{}{}
	}

	return res
}

// formatProcNetIP formats an IPv4 or IPv6 address in the exact host-word hex
// encoding used by Linux /proc/net/{udp,udp6,tcp,tcp6}.
func formatProcNetIP(ip netip.Addr, isV6 bool) string {
	if !isV6 {
		a4 := ip.As4()

		return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(a4[:]))
	}

	a16 := ip.As16()

	return fmt.Sprintf(
		"%08X%08X%08X%08X",
		binary.NativeEndian.Uint32(a16[0:4]),
		binary.NativeEndian.Uint32(a16[4:8]),
		binary.NativeEndian.Uint32(a16[8:12]),
		binary.NativeEndian.Uint32(a16[12:16]),
	)
}

// parseProcNetUID scans a Linux /proc/net/{udp,udp6,tcp,tcp6} stream for a
// live socket owned by a non-root UID whose local endpoint matches (ip, port)
// and whose remote port is 53 (NAT-redirected DNS) or 0 (unconnected UDP).
// Exact local IP matches take precedence over wildcard-bound sockets, and
// ambiguous multi-UID matches are rejected fail-closed.
func parseProcNetUID(r io.Reader, ip netip.Addr, port uint16, isV6 bool) (uid uint32, ok bool) {
	wantPort := fmt.Sprintf("%04X", port)
	wantExact := formatProcNetIP(ip, isV6) + ":" + wantPort
	wantAny := "00000000:" + wantPort
	if isV6 {
		wantAny = "00000000000000000000000000000000:" + wantPort
	}

	var (
		exactUID       uint32
		exactAmbiguous bool
		anyUID         uint32
		anyAmbiguous   bool
	)

	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			first = false
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}

		localAddr := strings.ToUpper(fields[1])
		isExact := localAddr == wantExact
		isAny := !isExact && localAddr == wantAny
		if !isExact && !isAny {
			continue
		}

		remAddr := fields[2]
		colon := strings.LastIndexByte(remAddr, ':')
		if colon < 0 || colon+1 >= len(remAddr) {
			continue
		}
		remPort := strings.ToUpper(remAddr[colon+1:])
		if remPort != "0035" && remPort != "0000" {
			continue
		}

		parsedUID, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil || parsedUID == 0 {
			continue
		}
		u := uint32(parsedUID)

		if isExact {
			if exactUID == 0 {
				exactUID = u
			} else if exactUID != u {
				exactAmbiguous = true
			}
		} else {
			if anyUID == 0 {
				anyUID = u
			} else if anyUID != u {
				anyAmbiguous = true
			}
		}
	}

	if exactUID != 0 {
		if exactAmbiguous {
			return 0, false
		}

		return exactUID, true
	}

	if anyUID != 0 && !anyAmbiguous {
		return anyUID, true
	}

	return 0, false
}

// zeroResponseTTLs sets TTL=0 (and SOA Minttl=0) on all non-OPT resource
// records in msg so Android's shared per-network netd cache neither serves an
// allowlisted app's positive ad reply to filtered apps nor serves a filtered
// block reply to an allowlisted app.  EDNS0 OPT records are preserved intact.
func zeroResponseTTLs(msg *dns.Msg) {
	if msg == nil {
		return
	}

	zeroRRSlice := func(rrs []dns.RR) {
		for _, rr := range rrs {
			if rr == nil {
				continue
			}
			if _, isOPT := rr.(*dns.OPT); isOPT {
				continue
			}
			rr.Header().Ttl = 0
			if soa, isSOA := rr.(*dns.SOA); isSOA {
				soa.Minttl = 0
			}
		}
	}

	zeroRRSlice(msg.Answer)
	zeroRRSlice(msg.Ns)
	zeroRRSlice(msg.Extra)
}
