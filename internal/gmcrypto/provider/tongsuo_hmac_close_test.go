//go:build (linux || windows) && cgo

package provider

import (
	"bytes"
	"runtime"
	"testing"
)

func TestTongsuoHMACExplicitCloseFreesNativeContextOnce(t *testing.T) {
	p := Tongsuo{}
	key := bytes.Repeat([]byte{0x24}, 32)
	message := bytes.Repeat([]byte("hmac-close-regression"), 64)
	for i := 0; i < 512; i++ {
		h, err := p.NewHMAC(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Write(message); err != nil {
			t.Fatal(err)
		}
		sum, err := h.Sum()
		if err != nil {
			t.Fatal(err)
		}
		if len(sum) != 32 {
			t.Fatalf("unexpected HMAC-SM3 size %d", len(sum))
		}
		h.Close()
		h.Close()
	}
	runtime.GC()
	runtime.GC()
}
