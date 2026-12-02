package site

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

const (
	// BlockSize is the size of every stored block. One size for all blocks keeps file sizes and
	// file boundaries hidden from the nodes that store them.
	BlockSize = 1 << 16

	nonceSize = 12
	tagSize   = 16

	// DataSize is the number of plaintext bytes one block carries.
	DataSize = BlockSize - nonceSize - tagSize

	// MaxBlocks bounds a version so that its record fits in one message.
	MaxBlocks = 2048
)

// A BlockID is the SHA-256 hash of a stored block.
type BlockID [sha256.Size]byte

// IDOf names a stored block.
func IDOf(stored []byte) BlockID { return sha256.Sum256(stored) }

// A sealer encrypts and decrypts the blocks of one site.
type sealer struct {
	aead     cipher.AEAD
	nonceKey []byte
}

func newSealer(read [16]byte) sealer {
	block, err := aes.NewCipher(derive(read[:], "cmpute block cipher v1", 32))
	if err != nil {
		panic(err) // the key length is a valid constant
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return sealer{aead: aead, nonceKey: derive(read[:], "cmpute block nonce v1", 32)}
}

// seal encrypts DataSize bytes into one stored block. The nonce is a keyed hash of the plaintext:
// equal data gives equal blocks, so an unchanged file keeps its blocks from version to version,
// and a nonce never repeats for different data.
func (s sealer) seal(plain []byte) []byte {
	mac := hmac.New(sha256.New, s.nonceKey)
	mac.Write(plain)
	nonce := mac.Sum(nil)[:nonceSize]
	stored := make([]byte, nonceSize, BlockSize)
	copy(stored, nonce)
	return s.aead.Seal(stored, nonce, plain, nil)
}

// Open decrypts a stored block of the address's site.
func (a Address) Open(stored []byte) ([]byte, error) {
	if len(stored) != BlockSize {
		return nil, errors.New("site: a stored block has the wrong size")
	}
	plain, err := newSealer(a.read).aead.Open(nil, stored[:nonceSize], stored[nonceSize:], nil)
	if err != nil {
		return nil, errors.New("site: the block does not belong to this site or is damaged")
	}
	return plain, nil
}
