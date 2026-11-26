package shadowstream

import (
	"crypto/cipher"
	"encoding/binary"

	"golang.org/x/crypto/salsa20/salsa"
)

const (
	salsa20KeySize   = 32
	salsa20NonceSize = 8
	salsa20BlockSize = 64
)

type salsa20Stream struct {
	key     [salsa20KeySize]byte
	counter [16]byte
	buf     [salsa20BlockSize]byte
	bufUsed int
}

func newSalsa20(nonce, key []byte) cipher.Stream {
	s := &salsa20Stream{
		bufUsed: salsa20BlockSize,
	}
	copy(s.key[:], key)
	copy(s.counter[:salsa20NonceSize], nonce)
	return s
}

func (s *salsa20Stream) incrementCounter(blocks uint64) {
	v := binary.LittleEndian.Uint64(s.counter[8:])
	binary.LittleEndian.PutUint64(s.counter[8:], v+blocks)
}

func (s *salsa20Stream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("shadowstream: output smaller than input")
	}

	if s.bufUsed < salsa20BlockSize {
		n := len(src)
		if rem := salsa20BlockSize - s.bufUsed; n > rem {
			n = rem
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ s.buf[s.bufUsed+i]
		}
		s.bufUsed += n
		dst = dst[n:]
		src = src[n:]
		if len(src) == 0 {
			return
		}
	}

	if full := (len(src) / salsa20BlockSize) * salsa20BlockSize; full > 0 {
		salsa.XORKeyStream(dst[:full], src[:full], &s.counter, &s.key)
		s.incrementCounter(uint64(full / salsa20BlockSize))
		dst = dst[full:]
		src = src[full:]
		if len(src) == 0 {
			return
		}
	}

	var zero [salsa20BlockSize]byte
	salsa.XORKeyStream(s.buf[:], zero[:], &s.counter, &s.key)
	s.incrementCounter(1)
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] ^ s.buf[i]
	}
	s.bufUsed = len(src)
}

type salsa20Key []byte

func (k salsa20Key) IVSize() int                       { return salsa20NonceSize }
func (k salsa20Key) Encrypter(iv []byte) cipher.Stream { return newSalsa20(iv, k) }
func (k salsa20Key) Decrypter(iv []byte) cipher.Stream { return k.Encrypter(iv) }

func Salsa20(key []byte) (Cipher, error) {
	if len(key) != salsa20KeySize {
		return nil, KeySizeError(salsa20KeySize)
	}
	return salsa20Key(key), nil
}
