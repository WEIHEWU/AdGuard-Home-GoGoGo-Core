package proxy

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/AdguardTeam/golibs/netutil"
)

const (
	arpaV4Suffix = ".in-addr.arpa"
	arpaV6Suffix = ".ip6.arpa"
)

// extractReversedAddr searches for a valid reversed ARPA subdomain within
// domain and returns the encoded IP prefix.  It hardens against GHSA-8xv2-p3c9-j63f
// (negative slice index panic on malformed short labels like "ab.ip6.arpa" and
// leading-zero IPv4 ARPA octets like "00.1.168.192.in-addr.arpa") before
// delegating prefix construction to [netutil.PrefixFromReversedAddr].
func extractReversedAddr(domain string) (pref netip.Prefix, err error) {
	domain = strings.TrimSuffix(domain, ".")
	if err = netutil.ValidateDomainName(domain); err != nil {
		return netip.Prefix{}, err
	}

	domain = strings.ToLower(domain)

	var (
		sufLen int
		idxFn  func(string) int
		isV4   bool
	)
	switch {
	case strings.HasSuffix(domain, arpaV4Suffix[1:]):
		sufLen = len(arpaV4Suffix)
		idxFn = safeIndexFirstV4Label
		isV4 = true
	case strings.HasSuffix(domain, arpaV6Suffix[1:]):
		sufLen = len(arpaV6Suffix)
		idxFn = safeIndexFirstV6Label
	default:
		return netip.Prefix{}, netutil.ErrNotAReversedSubnet
	}

	domLen := len(domain)
	if domLen != sufLen-1 && (domLen < sufLen || domain[domLen-sufLen] != '.') {
		return netip.Prefix{}, netutil.ErrNotAReversedSubnet
	}

	arpa := domain[idxFn(domain):]
	if isV4 && hasLeadingZeroIPv4Octet(arpa) {
		return netip.Prefix{}, netutil.ErrNotAReversedSubnet
	}

	return netutil.PrefixFromReversedAddr(arpa)
}

// safeIndexFirstV4Label returns the non-negative start index of the reversed
// IPv4 address labels within domain.
func safeIndexFirstV4Label(domain string) (idx int) {
	idx = len(domain) - len(arpaV4Suffix) + 1
	if idx <= 0 {
		return 0
	}

	for labelsNum := 0; labelsNum < net.IPv4len && idx > 0; labelsNum++ {
		curIdx := strings.LastIndexByte(domain[:idx-1], '.') + 1
		if !isStrictIPv4Octet(domain[curIdx : idx-1]) {
			break
		}

		idx = curIdx
	}

	return idx
}

// safeIndexFirstV6Label returns the non-negative start index of the reversed
// IPv6 nibble labels within domain, avoiding negative slicing on malformed
// multi-char labels like "ab.ip6.arpa".
func safeIndexFirstV6Label(domain string) (idx int) {
	idx = len(domain) - len(arpaV6Suffix) + 1
	if idx <= 0 {
		return 0
	}

	const nibbleStep = len("a.")
	for labelsNum := 0; labelsNum < net.IPv6len*2 && idx >= nibbleStep; labelsNum++ {
		curIdx := idx - nibbleStep
		if (curIdx > 0 && domain[curIdx-1] != '.') || !isHexByte(domain[curIdx]) {
			break
		}

		idx = curIdx
	}

	return idx
}

func isStrictIPv4Octet(label string) bool {
	if len(label) == 0 || (len(label) > 1 && label[0] == '0') {
		return false
	}

	_, err := strconv.ParseUint(label, 10, 8)
	return err == nil
}

func hasLeadingZeroIPv4Octet(arpa string) bool {
	cutLen := len(arpa) - len(arpaV4Suffix) + 1
	if cutLen <= 0 {
		return false
	}
	prefix := strings.TrimSuffix(arpa[:cutLen], ".")
	if prefix == "" {
		return false
	}
	for _, label := range strings.Split(prefix, ".") {
		if len(label) > 1 && label[0] == '0' {
			return true
		}
	}
	return false
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
