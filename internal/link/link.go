package link

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// MaxPayload bounds the payload of one request or reply.
	MaxPayload = 1 << 17

	// maxServing bounds the requests one peer may have in progress on a link. A request is in
	// progress from the moment it is read until its reply starts to go out.
	maxServing = 256

	// writeTimeout closes a link whose peer has stopped reading.
	writeTimeout = 30 * time.Second
)

// Status codes every link understands. Applications define the codes in between.
const (
	OK   uint8 = 0
	Busy uint8 = 255 // the peer has too many of this link's requests in progress
)

// ErrClosed reports that the link went down before a reply arrived.
var ErrClosed = errors.New("link: closed")

// A frame is a 4-byte length, then a kind, a request id, a code (the method of a request, the
// status of a reply) and the payload.
const (
	frameHeader = 1 + 8 + 1

	kindRequest = 0
	kindReply   = 1
	kindCancel  = 2 // the caller no longer waits for the request with this id
)

// A Handler serves one request of a link's peer. Its context ends when the peer cancels the
// request or the link closes.
type Handler func(ctx context.Context, method uint8, payload []byte) (status uint8, reply []byte)

type reply struct {
	status  uint8
	payload []byte
}

// A Link is one connection to a peer on which both sides send requests and receive replies.
type Link struct {
	conn    net.Conn
	peer    ed25519.PublicKey
	handler Handler

	// writing holds one token while a frame goes out. It is a channel so that senders queued
	// behind a peer that stopped reading are released the moment the link closes.
	writing chan struct{}

	mu      sync.Mutex
	nextID  uint64
	waiting map[uint64]chan reply         // our requests awaiting a reply
	serving map[uint64]context.CancelFunc // the peer's requests in progress
	closed  chan struct{}
}

// New starts serving the peer's requests on conn with handler.
func New(conn net.Conn, peer ed25519.PublicKey, handler Handler) *Link {
	l := &Link{
		conn:    conn,
		peer:    peer,
		handler: handler,
		writing: make(chan struct{}, 1),
		waiting: map[uint64]chan reply{},
		serving: map[uint64]context.CancelFunc{},
		closed:  make(chan struct{}),
	}
	go l.read()
	return l
}

// Peer returns the identity the other side proved.
func (l *Link) Peer() ed25519.PublicKey { return l.peer }

// Done is closed when the link is down.
func (l *Link) Done() <-chan struct{} { return l.closed }

// Close takes the link down. Pending calls fail with ErrClosed and requests in progress are
// cancelled.
func (l *Link) Close() {
	l.mu.Lock()
	select {
	case <-l.closed:
		l.mu.Unlock()
		return
	default:
	}
	close(l.closed)
	for _, cancel := range l.serving {
		cancel()
	}
	l.mu.Unlock()
	// Closing says goodbye to the peer, which takes a while when the peer has stopped reading.
	// Nothing may wait for that: the lock is released first.
	l.conn.Close()
}

// Call sends a request and waits for its reply. When ctx ends first, the peer is told to stop.
func (l *Link) Call(ctx context.Context, method uint8, payload []byte) (status uint8, response []byte, err error) {
	if len(payload) > MaxPayload {
		return 0, nil, fmt.Errorf("link: request of %d bytes exceeds %d", len(payload), MaxPayload)
	}
	result := make(chan reply, 1)
	l.mu.Lock()
	l.nextID++
	id := l.nextID
	l.waiting[id] = result
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.waiting, id)
		l.mu.Unlock()
	}()

	limit, _ := ctx.Deadline()
	if err := l.send(kindRequest, id, method, payload, limit); err != nil {
		return 0, nil, err
	}
	select {
	case r := <-result:
		return r.status, r.payload, nil
	case <-ctx.Done():
		// Telling the peer is best effort and must not hold the caller up: a peer that has
		// stopped reading is exactly the kind a caller gives up on.
		go l.send(kindCancel, id, 0, nil, time.Time{})
		return 0, nil, ctx.Err()
	case <-l.closed:
		return 0, nil, ErrClosed
	}
}

// turn waits until a frame of this goroutine may go out.
func (l *Link) turn() error {
	select {
	case l.writing <- struct{}{}:
		return nil
	case <-l.closed:
		return ErrClosed
	}
}

// send writes one frame when its turn has come.
func (l *Link) send(kind uint8, id uint64, code uint8, payload []byte, limit time.Time) error {
	if err := l.turn(); err != nil {
		return err
	}
	return l.write(kind, id, code, payload, limit)
}

// write writes the frame whose turn it is. A peer that does not take it within writeTimeout, or
// by the limit the caller has for the whole request if that comes first, has stopped reading: the
// link is closed, because half a frame cannot be taken back.
func (l *Link) write(kind uint8, id uint64, code uint8, payload []byte, limit time.Time) error {
	defer func() { <-l.writing }()
	// Built only now: frames that wait behind a slow peer would each be a second copy of their
	// payload.
	frame := make([]byte, 4+frameHeader, 4+frameHeader+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(frameHeader+len(payload)))
	frame[4] = kind
	binary.BigEndian.PutUint64(frame[5:], id)
	frame[13] = code
	frame = append(frame, payload...)

	deadline := time.Now().Add(writeTimeout)
	if !limit.IsZero() && limit.Before(deadline) {
		deadline = limit
	}
	l.conn.SetWriteDeadline(deadline)
	if _, err := l.conn.Write(frame); err != nil {
		l.Close()
		return ErrClosed
	}
	return nil
}

func (l *Link) read() {
	defer l.Close()
	header := make([]byte, 4+frameHeader)
	for {
		if _, err := io.ReadFull(l.conn, header); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint32(header))
		if length < frameHeader || length > frameHeader+MaxPayload {
			return // not a peer speaking this protocol
		}
		kind, id, code := header[4], binary.BigEndian.Uint64(header[5:]), header[13]
		payload := make([]byte, length-frameHeader)
		if _, err := io.ReadFull(l.conn, payload); err != nil {
			return
		}
		switch kind {
		case kindRequest:
			l.serve(id, code, payload)
		case kindReply:
			l.mu.Lock()
			result := l.waiting[id]
			l.mu.Unlock()
			if result != nil {
				result <- reply{status: code, payload: payload} // buffered; one reply per id
				l.mu.Lock()
				delete(l.waiting, id)
				l.mu.Unlock()
			}
		case kindCancel:
			l.mu.Lock()
			cancel := l.serving[id]
			l.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		default:
			return
		}
	}
}

// serve starts the handler for one request in a goroutine of its own, or refuses the request
// when the link has no room for it.
//
// What a peer can make a link hold is bounded by maxServing, whether or not the peer reads. A
// request keeps its place while its reply waits for its turn, and a request beyond the limit is
// refused by the reading goroutine itself, which reads nothing further until the peer took the
// refusal. A peer that takes neither is closed by write.
func (l *Link) serve(id uint64, method uint8, payload []byte) {
	ctx, cancel := context.WithCancel(context.Background())
	l.mu.Lock()
	_, duplicate := l.serving[id]
	full := len(l.serving) >= maxServing
	if !duplicate && !full {
		l.serving[id] = cancel
	}
	l.mu.Unlock()
	if duplicate || full {
		cancel()
		if full {
			l.send(kindReply, id, Busy, nil, time.Time{})
		}
		return
	}
	go func() {
		status, response := l.handler(ctx, method, payload)
		cancel()
		if len(response) > MaxPayload {
			panic(fmt.Sprintf("link: handler for method %d replied with %d bytes", method, len(response)))
		}
		// The place is given up before the reply goes out, not after: a peer that sends its next
		// request the moment it has a reply must not find the link busy.
		err := l.turn()
		l.mu.Lock()
		delete(l.serving, id)
		l.mu.Unlock()
		if err == nil {
			l.write(kindReply, id, status, response, time.Time{})
		}
	}()
}
