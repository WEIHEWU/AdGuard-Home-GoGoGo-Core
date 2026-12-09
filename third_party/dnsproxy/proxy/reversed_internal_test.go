package proxy

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractReversedAddr_Hardened(t *testing.T) {
	t.Parallel()

	t.Run("ipv6_malformed_no_panic_ghsa", func(t *testing.T) {
		t.Parallel()

		// Previously caused slice bounds out-of-range [-1:0] panic in golibs@v0.35.16.
		for _, domain := range []string{
			"ab.ip6.arpa.",
			"ab.ip6.arpa",
			"a.ip6.arpa.",
			"zz.a.ip6.arpa.",
			"0.ab.ip6.arpa.",
			"ip6.arpa.",
		} {
			assert.NotPanics(t, func() {
				_, _ = extractReversedAddr(domain)
			}, "domain=%s", domain)
		}
	})

	t.Run("ipv4_valid_and_leading_zero", func(t *testing.T) {
		t.Parallel()

		pref, err := extractReversedAddr("1.1.168.192.in-addr.arpa.")
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("192.168.1.1/32"), pref)

		// Leading-zero octet "00" must not be treated as a valid reversed IPv4 octet.
		pref00, err := extractReversedAddr("00.1.168.192.in-addr.arpa.")
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("192.168.1.0/24"), pref00)
	})

	t.Run("ipv6_loopback", func(t *testing.T) {
		t.Parallel()

		pref, err := extractReversedAddr(
			"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
		)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParsePrefix("::1/128"), pref)
	})
}
