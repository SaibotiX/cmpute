// Package site defines what a site is on the network: its address and owner key, the encrypted
// fixed-size blocks that hold its files, and the signed record that announces a version.
//
// A version is one byte stream cut into blocks of DataSize bytes: a manifest that maps file names
// to ranges, followed by the files. Every block is encrypted with a key only readers hold and is
// named by the hash of its ciphertext, so nodes storing a site can verify it but not read it.
package site

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

// encoding is lower-case so an address is a valid host name label.
var encoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// A SlotID names the place in the network that holds a site's current version. It is the first
// half of the hash of the site's public key, which lets anyone check that a record belongs there.
type SlotID [16]byte

func (s SlotID) String() string { return encoding.EncodeToString(s[:]) }

func slotOf(publicKey []byte) SlotID {
	sum := sha256.Sum256(publicKey)
	return SlotID(sum[:16])
}

// An Address is all a reader needs: the slot to ask for and the key that decrypts its blocks.
// Storing nodes see only the slot.
type Address struct {
	Slot SlotID
	read [16]byte
}

const (
	addressVersion = 1
	addressBytes   = 1 + 16 + 16 + 2 // version, slot, read key, checksum

	// AddressLength is the number of characters in a written address.
	AddressLength = addressBytes * 8 / 5
)

func addressChecksum(body []byte) []byte {
	sum := sha256.Sum256(append([]byte("cmpute address"), body...))
	return sum[:2]
}

func (a Address) String() string {
	raw := append([]byte{addressVersion}, a.Slot[:]...)
	raw = append(raw, a.read[:]...)
	return encoding.EncodeToString(append(raw, addressChecksum(raw)...))
}

// ParseAddress reads an address as written by String, in either letter case.
func ParseAddress(s string) (Address, error) {
	var a Address
	if len(s) != AddressLength {
		return a, fmt.Errorf("an address has %d characters, this one has %d", AddressLength, len(s))
	}
	// The decoder skips line breaks, so only the decoded length shows that every character counted.
	raw, err := encoding.DecodeString(strings.ToLower(s))
	if err != nil || len(raw) != addressBytes {
		return a, errors.New("an address contains only the letters a-z and the digits 2-7")
	}
	body, sum := raw[:addressBytes-2], raw[addressBytes-2:]
	if string(addressChecksum(body)) != string(sum) {
		return a, errors.New("the address is mistyped: its checksum does not match")
	}
	if body[0] != addressVersion {
		return a, fmt.Errorf("address format %d is not supported by this version of cmpute", body[0])
	}
	copy(a.Slot[:], body[1:17])
	copy(a.read[:], body[17:33])
	return a, nil
}

// A Key is the secret of a site's owner: whoever holds it can publish new versions.
type Key struct{ seed [ed25519.SeedSize]byte }

const keyPrefix = "cmpute-site-key-1:"

// NewKey creates the key of a new site.
func NewKey() Key {
	var k Key
	rand.Read(k.seed[:])
	return k
}

func (k Key) signer() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k.seed[:]) }

// Address returns the public address of the key's site.
func (k Key) Address() Address {
	a := Address{Slot: slotOf(k.signer().Public().(ed25519.PublicKey))}
	copy(a.read[:], derive(k.seed[:], "cmpute read key v1", len(a.read)))
	return a
}

// Encode writes the secret as one line of text, for the owner to keep.
func (k Key) Encode() string { return keyPrefix + encoding.EncodeToString(k.seed[:]) }

// ParseKey reads a key written by Encode.
func ParseKey(s string) (Key, error) {
	var k Key
	text, ok := strings.CutPrefix(strings.TrimSpace(s), keyPrefix)
	if !ok {
		return k, fmt.Errorf("a site key starts with %q", keyPrefix)
	}
	seed, err := encoding.DecodeString(text)
	if err != nil || len(seed) != len(k.seed) {
		return k, errors.New("the site key is damaged")
	}
	copy(k.seed[:], seed)
	return k, nil
}

// derive expands a secret into an independent key for one purpose. The lengths asked for are
// constants far below HKDF's limit, its only failure.
func derive(secret []byte, purpose string, length int) []byte {
	key, err := hkdf.Key(sha256.New, secret, nil, purpose, length)
	if err != nil {
		panic(err)
	}
	return key
}
