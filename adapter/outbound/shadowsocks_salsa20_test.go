package outbound

import "testing"

func TestNewShadowSocksSalsa20AndRC4MD5(t *testing.T) {
	for _, cipher := range []string{"salsa20", "rc4-md5"} {
		ss, err := NewShadowSocks(ShadowSocksOption{
			Name:     "test-" + cipher,
			Server:   "127.0.0.1",
			Port:     8388,
			Password: "test-password",
			Cipher:   cipher,
			UDP:      true,
		})
		if err != nil {
			t.Fatalf("NewShadowSocks(%s) failed: %v", cipher, err)
		}
		if ss == nil {
			t.Fatalf("NewShadowSocks(%s) returned nil", cipher)
		}
	}
}

func TestNewShadowSocksRSalsa20(t *testing.T) {
	ssr, err := NewShadowSocksR(ShadowSocksROption{
		Name:     "test-ssr-salsa20",
		Server:   "127.0.0.1",
		Port:     8388,
		Password: "test-password",
		Cipher:   "salsa20",
		Protocol: "origin",
		Obfs:     "plain",
		UDP:      true,
	})
	if err != nil {
		t.Fatalf("NewShadowSocksR(salsa20) failed: %v", err)
	}
	if ssr == nil {
		t.Fatalf("NewShadowSocksR(salsa20) returned nil")
	}
}
