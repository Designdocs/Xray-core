package artx

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestNativeUDPReply(t *testing.T) {
	for _, tc := range []struct {
		name              string
		size, head        int
		borrowed, inPlace bool
	}{
		{"empty", 0, 0, false, true}, {"small", 128, 0, false, true}, {"one spare byte", buf.Size - 1, 0, false, true}, {"full", buf.Size, 0, false, false},
		{"space before payload", buf.Size - 1, 1, false, true}, {"borrowed spare capacity", 128, 0, true, false}, {"maximum", nativeUDPMaxPayload, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := make([]byte, tc.size+1)
			for i := 1; i < len(want); i++ {
				want[i] = byte(i * 11)
			}
			var packet *buf.Buffer
			var borrowed []byte
			if tc.borrowed {
				borrowed = append(bytes.Clone(want[1:]), 0xbe)
				packet = buf.FromBytes(borrowed[:tc.size])
			} else {
				packet = buf.New()
				packet.Extend(int32(tc.head))
				packet.Write(want[1:])
				packet.Advance(int32(tc.head))
			}
			defer packet.Release()
			got := nativeUDPReply(packet)
			if !bytes.Equal(got, want) {
				t.Fatal("context ID or payload changed")
			}
			if tc.inPlace != (packet.Len() == int32(len(got)) && &packet.Bytes()[0] == &got[0]) {
				t.Fatal("wrong storage ownership")
			}
			if tc.borrowed && (!bytes.Equal(borrowed[:tc.size], want[1:]) || borrowed[tc.size] != 0xbe) {
				t.Fatal("modified borrowed storage")
			}
		})
	}
}
