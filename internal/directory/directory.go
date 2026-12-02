// Package directory holds what a node knows about the contributors of the network: their signed
// descriptors, which of them are alive, and which of them are responsible for a key.
//
// Every node keeps the whole membership. A descriptor is admitted only after the node itself has
// connected to the address it names, and an address may carry only a few descriptors, so a
// contributor that exists only on paper cannot enter and one machine cannot pose as many.
package directory

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/wire"
)

const (
	// Lifetime is how long a descriptor stays valid. Contributors issue a new one well before it
	// runs out, so a node that left the network disappears from every directory within Lifetime.
	Lifetime = 3 * time.Hour

	// maxFuture is how far ahead of the local clock an issue time may lie.
	maxFuture = 10 * time.Minute

	// maxPerAddress bounds the descriptors one IP address may hold on the public network.
	maxPerAddress = 2

	descriptorContext = "cmpute descriptor v1"

	// DescriptorSize is the length of an encoded descriptor.
	DescriptorSize = ed25519.PublicKeySize + 32 + 8 + 16 + 2 + ed25519.SignatureSize

	digestEntry = 8 + 8 // a prefix of the node ID and the issue time
)

// A NodeID is the SHA-256 hash of a contributor's identity key.
type NodeID [sha256.Size]byte

// IDOf names the holder of an identity key.
func IDOf(identity ed25519.PublicKey) NodeID { return sha256.Sum256(identity) }

// A Descriptor is a contributor's signed statement of how to reach and how to encrypt to it.
type Descriptor struct {
	Identity  [ed25519.PublicKeySize]byte // signs the descriptor and proves the node on links
	Onion     [32]byte                    // X25519 key that onion layers are encrypted to
	Issued    time.Time
	Addr      netip.AddrPort
	signature [ed25519.SignatureSize]byte
}

// ID returns the node the descriptor describes.
func (d *Descriptor) ID() NodeID { return IDOf(d.Identity[:]) }

func (d *Descriptor) body() *wire.Writer {
	var w wire.Writer
	w.Raw(d.Identity[:])
	w.Raw(d.Onion[:])
	w.U64(uint64(d.Issued.Unix()))
	ip := d.Addr.Addr().As16()
	w.Raw(ip[:])
	w.U16(d.Addr.Port())
	return &w
}

// Encode returns the descriptor's canonical bytes.
func (d *Descriptor) Encode() []byte {
	w := d.body()
	w.Raw(d.signature[:])
	return w.Bytes()
}

// Issue creates a contributor's descriptor.
func Issue(identity ed25519.PrivateKey, onion [32]byte, addr netip.AddrPort, now time.Time) *Descriptor {
	d := &Descriptor{Onion: onion, Issued: now.Truncate(time.Second), Addr: addr}
	copy(d.Identity[:], identity.Public().(ed25519.PublicKey))
	copy(d.signature[:], ed25519.Sign(identity, append([]byte(descriptorContext), d.body().Bytes()...)))
	return d
}

// Decode parses a descriptor and verifies its signature.
func Decode(raw []byte) (*Descriptor, error) {
	if len(raw) != DescriptorSize {
		return nil, errors.New("directory: a descriptor has the wrong length")
	}
	r := wire.NewReader(raw)
	d := &Descriptor{}
	var ip [16]byte
	r.Fill(d.Identity[:])
	r.Fill(d.Onion[:])
	d.Issued = time.Unix(int64(r.U64()), 0)
	r.Fill(ip[:])
	d.Addr = netip.AddrPortFrom(netip.AddrFrom16(ip).Unmap(), r.U16())
	r.Fill(d.signature[:])
	if err := r.Done(); err != nil {
		return nil, err
	}
	if !ed25519.Verify(d.Identity[:], append([]byte(descriptorContext), d.body().Bytes()...), d.signature[:]) {
		return nil, errors.New("directory: the descriptor's signature is invalid")
	}
	if !usable(d.Onion) {
		return nil, errors.New("directory: nothing can be encrypted to the descriptor's onion key")
	}
	return d, nil
}

// usable reports whether onion layers can be encrypted to an X25519 key. With a handful of keys,
// the points of low order, an exchange with any key ends in the same known secret, and the
// exchange fails for exactly those. A contributor announcing one would be listed and put on paths
// that no packet can be built for, so such a descriptor is none.
func usable(onion [32]byte) bool {
	key, err := ecdh.X25519().NewPublicKey(onion[:])
	if err != nil {
		return false
	}
	_, err = exchanging.ECDH(key)
	return err == nil
}

// exchanging is the key of the trial exchange. Its secret protects nothing: any key does.
var exchanging = func() *ecdh.PrivateKey {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		panic(err) // every 32 bytes are an X25519 key
	}
	return key
}()

// Group returns the network block an address belongs to: the /16 of an IPv4 address, the /32 of
// an IPv6 address. Addresses of one group are assumed to be under one operator's control.
func Group(addr netip.Addr) netip.Prefix {
	bits := 32
	if addr.Is4() {
		bits = 16
	}
	prefix, _ := addr.Prefix(bits) // bits is valid for the address family
	return prefix
}

// A Verdict says what to do with a descriptor learned from a peer.
type Verdict int

const (
	Ignore  Verdict = iota // nothing new, expired, or not allowed in this directory
	Refresh                // a newer issue from a known node at its known address: admit as it is
	Verify                 // a new node or a new address: admit only after connecting to it
)

// A Directory is safe for concurrent use. It never returns a descriptor that has expired.
type Directory struct {
	private bool // a private network: any address may join, with no limit per address
	now     func() time.Time

	mu    sync.RWMutex
	nodes map[NodeID]*Descriptor
}

// New creates an empty directory. A directory of the public network admits only public addresses
// and limits the descriptors per address; a private one, for test and closed networks, does not.
func New(private bool, now func() time.Time) *Directory {
	return &Directory{private: private, now: now, nodes: map[NodeID]*Descriptor{}}
}

func (dir *Directory) alive(d *Descriptor) bool {
	now := dir.now()
	return !d.Issued.After(now.Add(maxFuture)) && d.Issued.Add(Lifetime).After(now)
}

// allowed reports whether d may be in the directory next to the nodes already there.
func (dir *Directory) allowed(d *Descriptor) bool {
	if !dir.alive(d) || !d.Addr.IsValid() || d.Addr.Port() == 0 {
		return false
	}
	if dir.private {
		return true
	}
	ip := d.Addr.Addr()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	sharing := 0
	for id, other := range dir.nodes {
		if id != d.ID() && other.Addr.Addr() == ip && dir.alive(other) {
			sharing++
		}
	}
	return sharing < maxPerAddress
}

// Judge says what a descriptor learned from a peer is worth.
func (dir *Directory) Judge(d *Descriptor) Verdict {
	dir.mu.RLock()
	defer dir.mu.RUnlock()
	if !dir.allowed(d) {
		return Ignore
	}
	known := dir.nodes[d.ID()]
	switch {
	case known == nil || !dir.alive(known) || known.Addr != d.Addr:
		if known != nil && dir.alive(known) && !d.Issued.After(known.Issued) {
			return Ignore
		}
		return Verify
	case d.Issued.After(known.Issued):
		return Refresh
	default:
		return Ignore
	}
}

// Add admits a descriptor whose node the caller has reached at its address, and reports whether
// the directory changed. Expired entries are dropped on the way.
func (dir *Directory) Add(d *Descriptor) bool {
	dir.mu.Lock()
	defer dir.mu.Unlock()
	for id, other := range dir.nodes {
		if !dir.alive(other) {
			delete(dir.nodes, id)
		}
	}
	if !dir.allowed(d) {
		return false
	}
	if known := dir.nodes[d.ID()]; known != nil && !d.Issued.After(known.Issued) {
		return false
	}
	dir.nodes[d.ID()] = d
	return true
}

// Get returns the live descriptor of a node, or nil.
func (dir *Directory) Get(id NodeID) *Descriptor {
	dir.mu.RLock()
	defer dir.mu.RUnlock()
	if d := dir.nodes[id]; d != nil && dir.alive(d) {
		return d
	}
	return nil
}

// Nodes returns every live descriptor in node ID order.
func (dir *Directory) Nodes() []*Descriptor {
	dir.mu.RLock()
	defer dir.mu.RUnlock()
	live := make([]*Descriptor, 0, len(dir.nodes))
	for _, d := range dir.nodes {
		if dir.alive(d) {
			live = append(live, d)
		}
	}
	slices.SortFunc(live, func(a, b *Descriptor) int {
		x, y := a.ID(), b.ID()
		return bytes.Compare(x[:], y[:])
	})
	return live
}

// Closest returns up to n live nodes in their order of responsibility for key. Nodes nearer to
// the key, by XOR of node ID and key, come first, except that a node from a network group already
// represented waits until every other group had its turn. Replicas of one key therefore spread
// over as many operators as the network has.
func (dir *Directory) Closest(key [32]byte, n int) []*Descriptor {
	type candidate struct {
		d        *Descriptor
		distance NodeID
	}
	var candidates []candidate
	for _, d := range dir.Nodes() {
		c := candidate{d: d, distance: d.ID()}
		for i := range c.distance {
			c.distance[i] ^= key[i]
		}
		candidates = append(candidates, c)
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return bytes.Compare(a.distance[:], b.distance[:])
	})
	var ordered []*Descriptor
	for len(candidates) > 0 && len(ordered) < n {
		seen := map[netip.Prefix]bool{}
		var waiting []candidate
		for _, c := range candidates {
			group := Group(c.d.Addr.Addr())
			if seen[group] {
				waiting = append(waiting, c)
				continue
			}
			seen[group] = true
			ordered = append(ordered, c.d)
		}
		candidates = waiting
	}
	return ordered[:min(n, len(ordered))]
}

// Digest summarises the directory for a peer: per live descriptor a prefix of the node ID and
// the issue time.
func (dir *Directory) Digest() []byte {
	var w wire.Writer
	for _, d := range dir.Nodes() {
		id := d.ID()
		w.Raw(id[:8])
		w.U64(uint64(d.Issued.Unix()))
	}
	return w.Bytes()
}

// News returns up to limit live descriptors that a peer with the given digest lacks or holds an
// older issue of, and whether there are more.
func (dir *Directory) News(digest []byte, limit int) (news []*Descriptor, more bool, err error) {
	if len(digest)%digestEntry != 0 {
		return nil, false, errors.New("directory: malformed digest")
	}
	theirs := make(map[[8]byte]uint64, len(digest)/digestEntry)
	for r := wire.NewReader(digest); r.Len() > 0; {
		var prefix [8]byte
		r.Fill(prefix[:])
		theirs[prefix] = r.U64()
	}
	for _, d := range dir.Nodes() {
		id := d.ID()
		if issued, known := theirs[[8]byte(id[:8])]; known && issued >= uint64(d.Issued.Unix()) {
			continue
		}
		if len(news) == limit {
			return news, true, nil
		}
		news = append(news, d)
	}
	return news, false, nil
}
