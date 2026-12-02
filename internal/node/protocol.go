// Package node is a participant of the network. Every node publishes and reads sites through
// three relays, and every node offers to relay for others and to keep replicas of sites. The
// network takes up the offer of the nodes it can reach: those are its contributors, the nodes
// listed in the directory.
//
// The files follow the roles: peers.go keeps links, membership.go the directory, relay.go carries
// onion packets, exit.go answers them against the replicas, replica.go is a replica, client.go
// sends requests, publish.go publishes and pins, repair.go restores lost replicas.
package node

import (
	"crypto/sha256"

	"github.com/SaibotiX/cmpute/internal/site"
)

const (
	// Replicas is the number of contributors that keep each site.
	Replicas = 6

	// candidates is how far down the order of responsibility a site may be stored or looked for
	// when nearer nodes are full or gone.
	candidates = 2 * Replicas
)

// Methods of a link request.
const (
	methodSync      uint8 = iota + 1 // exchange directory news
	methodOnion                      // carry an onion packet one relay further
	methodStat                       // replica: the sequence number of a slot's current version
	methodGetRecord                  // replica: the record of a slot's current version
	methodPutRecord                  // replica: offer a record, learn which blocks are missing
	methodGetBlock                   // replica: a stored block
	methodWantBlock                  // replica: is this block being waited for
	methodPutBlock                   // replica: store a block
)

// Statuses of a link reply, besides link.OK and link.Busy.
const (
	statusNotFound uint8 = iota + 1
	statusRefused        // malformed, not permitted for this peer, or not this node's to hold
	statusStale          // the replica holds or awaits a version that is not older, and sends it
	statusFull           // the replica has no room
)

// Commands a client sends to an exit: the first byte of an onion request.
const (
	commandGetRecord uint8 = iota + 1 // slot → record
	commandPutRecord                  // record → replicas that accepted, blocks they lack
	commandGetBlock                   // slot, block ID → block
	commandPutBlock                   // slot, block → replicas that stored it
)

// Answers: the first byte of an onion reply. An exit gives one of the first five; any relay may
// give one of the others when it cannot pass a request on.
const (
	answerOK uint8 = iota
	answerNotFound
	answerStale    // the network already holds a newer version
	answerRejected // the exit could not make sense of the request
	answerBusy     // nobody could say: contributors that may hold it are at their limit

	answerUnreachable // the relay could not connect to the next one
	answerFailed      // the next relay did not answer properly
	answerOverBudget  // the relay will not carry more uploads for this client right now
	answerExpired     // the packet is outside its validity window: the sender's clock is off
)

// placement is the key that decides which contributors are responsible for a slot.
func placement(slot site.SlotID) [32]byte {
	return sha256.Sum256(append([]byte("cmpute placement v1"), slot[:]...))
}

// packBits and unpackBits carry a missing-blocks list as a bitmap.
func packBits(bits []bool) []byte {
	packed := make([]byte, (len(bits)+7)/8)
	for i, set := range bits {
		if set {
			packed[i/8] |= 1 << (i % 8)
		}
	}
	return packed
}

func unpackBits(packed []byte, count int) ([]bool, bool) {
	if len(packed) != (count+7)/8 {
		return nil, false
	}
	bits := make([]bool, count)
	for i := range bits {
		bits[i] = packed[i/8]&(1<<(i%8)) != 0
	}
	return bits, true
}
