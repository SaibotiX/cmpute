// Package onion builds and peels the layered packets that carry one request through three relays
// and its reply back, so that no relay learns both where a request comes from and what it asks.
//
// A packet is an ephemeral X25519 key, a MAC, a header of one slot per relay and a body:
//
//	key (32) | mac (32) | header (3 x 104) | body (Small or Large)
//
// Each relay derives keys from the ephemeral key and its own onion key, checks the MAC over
// header and body, and decrypts both. Its slot names the next relay and carries the key and MAC
// for it; the relay shifts the header and fills the end with its own key stream, which the sender
// has accounted for. Every relay therefore sees a packet of the same size and cannot tell its
// place on the path. The relay whose slot names no successor is the exit and reads the request.
//
// A reply is sealed by the relay that produces it, with a key only the sender shares and a nonce
// of its own, and each relay on the way back adds a layer:
//
//	nonce (12) | body (Large or Small) | tag (16)
//
// Replies come in the size class opposite to the request's, so an error raised midway is
// indistinguishable from an answer.
package onion

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// Hops is the number of relays every request crosses.
	Hops = 3

	// Small and Large are the two body sizes. Padding every body to one of them hides what a
	// request is; a request of one class is answered in the other.
	Small = 512
	Large = 1<<16 + Small

	slotSize   = 32 + 32 + 32 + 8 // next relay, next ephemeral key, next MAC, expiry
	headerSize = Hops * slotSize
	overhead   = 32 + 32 + headerSize
	lengthSize = 4 // a body starts with the length of its payload
	nonceSize  = 12
	sealSize   = nonceSize + 16 // what sealing adds to a reply's body: the nonce and the tag

	// lifetime is how long after its creation a packet stays valid, rounded up to a full minute
	// so that the expiry does not reveal the sender's clock. Skew is how far a relay's clock may
	// differ from the sender's.
	lifetime = 2 * time.Minute
	Skew     = 5 * time.Minute
)

var (
	ErrNotOurs  = errors.New("onion: the packet is damaged or encrypted to another key")
	ErrExpired  = errors.New("onion: the packet is outside its validity window")
	ErrReplayed = errors.New("onion: the packet was already processed")
	ErrReply    = errors.New("onion: the reply is damaged")
)

// Capacity returns the largest payload a body of the given class carries.
func Capacity(class int) int { return class - lengthSize }

// Expiry returns the expiry time for a packet built now.
func Expiry(now time.Time) time.Time {
	return now.Add(lifetime).Truncate(time.Minute).Add(time.Minute)
}

// A Hop is one relay of a path: its node ID and the onion key from its descriptor.
type Hop struct {
	ID  [32]byte
	Key [32]byte
}

// hopKeys are the secrets a sender shares with one relay for one packet.
type hopKeys struct {
	header   []byte // stream key for the header
	mac      []byte // authenticates header and body as this relay receives them
	forward  []byte // stream key for the body on the way out
	backward []byte // stream key for a reply passing through on the way back
	reply    []byte // seals a reply this relay produces itself
	tag      [16]byte
}

func deriveKeys(shared, ephemeral, relayKey []byte) hopKeys {
	// HKDF fails only for output lengths far above the constants used here.
	prk, err := hkdf.Extract(sha256.New, shared, append(append([]byte{}, ephemeral...), relayKey...))
	if err != nil {
		panic(err)
	}
	expand := func(label string, length int) []byte {
		key, err := hkdf.Expand(sha256.New, prk, "cmpute onion v1 "+label, length)
		if err != nil {
			panic(err)
		}
		return key
	}
	k := hopKeys{
		header:   expand("header", 32),
		mac:      expand("mac", 32),
		forward:  expand("forward", 32),
		backward: expand("backward", 32),
		reply:    expand("reply", 32),
	}
	copy(k.tag[:], expand("replay", len(k.tag)))
	return k
}

// xorStream XORs data in place with the key stream of key. Every key encrypts one message, so
// the counter starts at zero.
func xorStream(key, data []byte) {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // the key length is a valid constant
	}
	cipher.NewCTR(block, make([]byte, aes.BlockSize)).XORKeyStream(data, data)
}

func sealer(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func authenticate(key, header, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(header)
	mac.Write(body)
	return mac.Sum(nil)
}

// pad puts payload into a body of the given class.
func pad(payload []byte, class int) ([]byte, error) {
	if len(payload) > Capacity(class) {
		return nil, fmt.Errorf("onion: payload of %d bytes exceeds %d", len(payload), Capacity(class))
	}
	body := make([]byte, class)
	binary.BigEndian.PutUint32(body, uint32(len(payload)))
	copy(body[lengthSize:], payload)
	return body, nil
}

func unpad(body []byte) ([]byte, error) {
	length := binary.BigEndian.Uint32(body)
	if int64(length) > int64(len(body)-lengthSize) {
		return nil, errors.New("onion: malformed body")
	}
	return body[lengthSize : lengthSize+int(length)], nil
}

func replyClass(class int) int {
	if class == Small {
		return Large
	}
	return Small
}

// Build wraps a request for the relays of path, the first relay outermost. class is Small or
// Large. The Opener decrypts the reply.
func Build(path [Hops]Hop, class int, payload []byte, expiry time.Time) ([]byte, *Opener, error) {
	if class != Small && class != Large {
		return nil, nil, fmt.Errorf("onion: %d is not a body size", class)
	}
	body, err := pad(payload, class)
	if err != nil {
		return nil, nil, err
	}
	opener := &Opener{size: replyClass(class) + sealSize}
	var ephemeral [Hops][]byte
	for i, hop := range path {
		relayKey, err := ecdh.X25519().NewPublicKey(hop.Key[:])
		if err != nil {
			return nil, nil, fmt.Errorf("onion: relay %d has an unusable key: %w", i+1, err)
		}
		secret, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		shared, err := secret.ECDH(relayKey)
		if err != nil {
			return nil, nil, fmt.Errorf("onion: relay %d has an unusable key: %w", i+1, err)
		}
		ephemeral[i] = secret.PublicKey().Bytes()
		opener.keys[i] = deriveKeys(shared, ephemeral[i], hop.Key[:])
	}

	// bodies[i] is the body as relay i receives it: every relay removes one layer.
	var bodies [Hops][]byte
	for i := Hops - 1; i >= 0; i-- {
		xorStream(opener.keys[i].forward, body)
		bodies[i] = append([]byte{}, body...)
	}

	// The filler is what the relays before the exit leave at the end of the header: each one
	// appends a slot of zeros and decrypts, shifting the rest forward.
	var filler []byte
	for i := range Hops - 1 {
		stream := make([]byte, headerSize+slotSize)
		xorStream(opener.keys[i].header, stream)
		filler = append(filler, make([]byte, slotSize)...)
		for j := range filler {
			filler[j] ^= stream[len(stream)-len(filler)+j]
		}
	}

	// Headers are built from the exit backwards, because each slot carries the next relay's MAC.
	var header []byte
	next := make([]byte, slotSize) // the exit's slot names no successor
	binary.BigEndian.PutUint64(next[96:], uint64(expiry.Unix()))
	for i := Hops - 1; i >= 0; i-- {
		if i == Hops-1 {
			xorStream(opener.keys[i].header, next)
			header = append(next, filler...)
		} else {
			header = append(next, header[:headerSize-slotSize]...)
			xorStream(opener.keys[i].header, header)
		}
		next = make([]byte, 0, slotSize)
		next = append(next, path[i].ID[:]...)
		next = append(next, ephemeral[i]...)
		next = append(next, authenticate(opener.keys[i].mac, header, bodies[i])...)
		next = binary.BigEndian.AppendUint64(next, uint64(expiry.Unix()))
	}
	// next now holds what the first relay needs; its node ID is the address, not part of the packet.
	packet := make([]byte, 0, overhead+class)
	packet = append(packet, next[32:96]...)
	packet = append(packet, header...)
	packet = append(packet, bodies[0]...)
	return packet, opener, nil
}

// An Opener decrypts the reply to one packet.
type Opener struct {
	keys [Hops]hopKeys
	size int
}

// Open decrypts a reply and reports which relay of the path produced it: Hops-1 is the exit, a
// lower index a relay that could not pass the request on.
func (o *Opener) Open(reply []byte) (hop int, payload []byte, err error) {
	if len(reply) != o.size {
		return 0, nil, ErrReply
	}
	layered := append([]byte{}, reply...)
	for i := range Hops {
		if body, err := sealer(o.keys[i].reply).Open(nil, layered[:nonceSize], layered[nonceSize:], nil); err == nil {
			payload, err := unpad(body)
			return i, payload, err
		}
		xorStream(o.keys[i].backward, layered)
	}
	return 0, nil, ErrReply
}

// A Peeled is a packet after one relay removed its layer.
type Peeled struct {
	// Next is the relay to pass Packet to. At the exit it is zero and Payload holds the request.
	Next    [32]byte
	Packet  []byte
	Payload []byte

	expiry time.Time
	keys   hopKeys
	class  int // of the reply
}

// Exit reports whether this relay is the last one and has to answer the request itself.
func (p *Peeled) Exit() bool { return p.Next == [32]byte{} }

// Large reports whether the request is of the large class, the one that carries data into the
// network.
func (p *Peeled) Large() bool { return p.class == Small }

// Deadline is the moment after which nobody waits for the packet's reply any more.
func (p *Peeled) Deadline() time.Time { return p.expiry }

// ReplySize is the exact size a reply to this packet has at every relay.
func (p *Peeled) ReplySize() int { return p.class + sealSize }

// Peel removes a relay's layer from a packet. keys are the relay's onion keys, the current one
// and those it still honours.
func Peel(keys []*ecdh.PrivateKey, packet []byte) (*Peeled, error) {
	class := len(packet) - overhead
	if class != Small && class != Large {
		return nil, ErrNotOurs
	}
	ephemeral, mac := packet[:32], packet[32:64]
	header, body := packet[64:64+headerSize], packet[64+headerSize:]
	sender, err := ecdh.X25519().NewPublicKey(ephemeral)
	if err != nil {
		return nil, ErrNotOurs
	}
	for _, key := range keys {
		shared, err := key.ECDH(sender)
		if err != nil {
			continue
		}
		k := deriveKeys(shared, ephemeral, key.PublicKey().Bytes())
		if !hmac.Equal(mac, authenticate(k.mac, header, body)) {
			continue
		}
		// Decrypting the header extended by one empty slot yields this relay's slot followed by
		// the header for the next relay.
		extended := make([]byte, headerSize+slotSize)
		copy(extended, header)
		xorStream(k.header, extended)
		slot, nextHeader := extended[:slotSize], extended[slotSize:]
		peeled := append([]byte{}, body...)
		xorStream(k.forward, peeled)

		p := &Peeled{
			Next:   [32]byte(slot[:32]),
			expiry: time.Unix(int64(binary.BigEndian.Uint64(slot[96:])), 0),
			keys:   k,
			class:  replyClass(class),
		}
		if p.Exit() {
			if p.Payload, err = unpad(peeled); err != nil {
				return nil, ErrNotOurs
			}
			return p, nil
		}
		p.Packet = make([]byte, 0, len(packet))
		p.Packet = append(p.Packet, slot[32:96]...)
		p.Packet = append(p.Packet, nextHeader...)
		p.Packet = append(p.Packet, peeled...)
		return p, nil
	}
	return nil, ErrNotOurs
}

// Seal makes the reply of this relay: the exit's answer, or the report of a relay that could
// not pass the request on. The nonce is random because the key is the packet's and a relay cannot
// promise to seal once per packet: it forgets a packet after its expiry and all of them when it
// restarts, and a copy sent again then gets a second reply.
func (p *Peeled) Seal(payload []byte) ([]byte, error) {
	body, err := pad(payload, p.class)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize, p.ReplySize())
	rand.Read(nonce)
	return sealer(p.keys.reply).Seal(nonce, nonce, body, nil), nil
}

// Wrap adds this relay's layer to a reply that came back from the next relay.
func (p *Peeled) Wrap(reply []byte) ([]byte, error) {
	if len(reply) != p.ReplySize() {
		return nil, ErrReply
	}
	wrapped := append([]byte{}, reply...)
	xorStream(p.keys.backward, wrapped)
	return wrapped, nil
}

// A Replay lets a relay process every packet once and only while it is valid. Without it, a
// relay could resend a packet it forwarded and watch where the copies surface.
type Replay struct {
	now func() time.Time

	mu    sync.Mutex
	seen  map[[16]byte]time.Time // packet tag to the time it may be forgotten
	swept time.Time
}

func NewReplay(now func() time.Time) *Replay {
	return &Replay{now: now, seen: map[[16]byte]time.Time{}}
}

// Admit reports whether a peeled packet may be processed, and remembers it if so.
func (r *Replay) Admit(p *Peeled) error {
	now := r.now()
	if p.expiry.Before(now.Add(-Skew)) || p.expiry.After(now.Add(lifetime+time.Minute+Skew)) {
		return ErrExpired
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.swept) >= time.Minute {
		for tag, forget := range r.seen {
			if forget.Before(now) {
				delete(r.seen, tag)
			}
		}
		r.swept = now
	}
	if _, seen := r.seen[p.keys.tag]; seen {
		return ErrReplayed
	}
	r.seen[p.keys.tag] = p.expiry.Add(Skew)
	return nil
}
