package protocol_test

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol/bittorrent"
	"github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/common/protocol/tls"
)

func TestShortTCPSniffPrefixes(t *testing.T) {
	for _, tc := range []struct {
		name, partial string
		sniff         func([]byte) error
	}{
		{"HTTP", "cOnNeC", func(p []byte) error { _, err := http.SniffHTTP(p, context.Background()); return err }},
		{"TLS", "\x16\x03\x01\x00", func(p []byte) error { _, err := tls.SniffTLS(p); return err }},
		{"BitTorrent", "\x13BitTorrent protoco", func(p []byte) error { _, err := bittorrent.SniffBittorrent(p); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i <= len(tc.partial); i++ {
				if err := tc.sniff([]byte(tc.partial[:i])); !errors.Is(err, common.ErrNoClue) {
					t.Fatalf("valid prefix %q: %v", tc.partial[:i], err)
				}
			}
			for _, p := range []string{"4", "40", "4096\n"} {
				if err := tc.sniff([]byte(p)); err == nil || errors.Is(err, common.ErrNoClue) {
					t.Fatalf("impossible prefix %q: %v", p, err)
				}
			}
		})
	}
}
