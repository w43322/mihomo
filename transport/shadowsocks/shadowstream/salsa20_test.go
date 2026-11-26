package shadowstream

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/salsa20"
)

func TestSalsa20ChunkedMatchesStandard(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i*7 + 3)
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	plaintext := make([]byte, 517)
	for i := range plaintext {
		plaintext[i] = byte((i*31 + 17) & 0xff)
	}

	expected := make([]byte, len(plaintext))
	salsa20.XORKeyStream(expected, plaintext, nonce, &key)

	ciph, err := Salsa20(key[:])
	if err != nil {
		t.Fatalf("Salsa20 init failed: %v", err)
	}
	if ciph.IVSize() != 8 {
		t.Fatalf("unexpected IVSize: got %d, want 8", ciph.IVSize())
	}

	// Encrypt using irregular chunk sizes crossing 64-byte block boundaries.
	enc := ciph.Encrypter(nonce)
	chunks := []int{1, 3, 7, 13, 40, 63, 64, 65, 128, 133}
	got := make([]byte, len(plaintext))
	offset := 0
	for _, size := range chunks {
		end := offset + size
		if end > len(plaintext) {
			end = len(plaintext)
		}
		enc.XORKeyStream(got[offset:end], plaintext[offset:end])
		offset = end
	}
	if offset < len(plaintext) {
		enc.XORKeyStream(got[offset:], plaintext[offset:])
	}

	if !bytes.Equal(got, expected) {
		t.Fatalf("chunked salsa20 ciphertext does not match standard salsa20.XORKeyStream")
	}

	// Decrypt back in different chunk sizes and verify round-trip.
	dec := ciph.Decrypter(nonce)
	recovered := make([]byte, len(plaintext))
	dec.XORKeyStream(recovered[:19], got[:19])
	dec.XORKeyStream(recovered[19:19+192], got[19:19+192])
	dec.XORKeyStream(recovered[19+192:], got[19+192:])

	if !bytes.Equal(recovered, plaintext) {
		t.Fatalf("decrypted plaintext does not match original")
	}
}
