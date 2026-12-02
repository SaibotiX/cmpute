// Package consent holds what a person is told before cmpute uses their computer for other
// people, and their answer. Nothing is done for the network until the owner of the computer has
// read the notice and agreed. The answer is asked for again whenever a later version of cmpute
// would use the computer in a way the notice they agreed to does not say.
package consent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version names the notice. Raise it with every change to what cmpute does on a computer that
// its owner would want to know of: everyone is then asked again.
const Version = 1

const (
	// Patience is how long cmpute waits for an answer before it closes.
	Patience = 10 * time.Minute

	// Grace is how long it stays open after a refusal, for the owner to think again.
	Grace = time.Minute
)

// Why cmpute closed without starting.
var (
	ErrDeclined   = errors.New("not started: you did not agree to what cmpute does on this computer")
	ErrUnanswered = errors.New("not started: nobody answered whether cmpute may do its part on this computer")
)

// Terms are the facts about one node that the notice states.
type Terms struct {
	Dir      string // where the node keeps what it stores
	Storage  string // the most it stores for others right now, like "1.2 GiB"
	Busy     string // the traffic it carries in a second while the computer is in use
	Idle     string // and while the computer is idle; equal to Busy when the two do not differ
	Measured bool   // whether cmpute can tell how busy this computer is
	Port     string // the TCP port other nodes connect to
}

// Notice says in plain words what cmpute does on a computer, one paragraph per entry.
func Notice(t Terms) []string {
	traffic := fmt.Sprintf("%s a second while you use the computer, and up to %s a second while it is idle", t.Busy, t.Idle)
	switch {
	case t.Busy == t.Idle:
		traffic = fmt.Sprintf("at most %s a second", t.Idle)
	case !t.Measured:
		traffic = fmt.Sprintf("%s a second: cmpute cannot tell how busy this computer is, so it stays at its least", t.Busy)
	}
	return []string{
		"cmpute has no servers. The computers of the people who use it are the network, and while " +
			"cmpute runs, this computer is one of them. This is what it does for other people; " +
			"their computers do the same for you.",
		"Network: it passes on encrypted traffic of other people and hands out what it stores " +
			"for them. In and out together that is " + traffic + ". The other computers of the " +
			"network learn this computer's IP address.",
		"Disk: it keeps encrypted pieces of other people's sites in " + t.Dir + ", at most " +
			t.Storage + " right now. The amount follows the free space on the disk and never " +
			"takes the last gigabyte. Nobody at this computer, you included, can read these " +
			"pieces or choose them.",
		"Processor and memory: encrypting and checking that traffic takes some of both, the " +
			"more traffic the more.",
		"Other computers can make use of this one only if they can connect to it on TCP port " +
			t.Port + ". Behind a home router that needs this port forwarded to this computer; " +
			"until then it relays and stores nothing, and can publish less.",
		"cmpute does this for as long as it runs, also while its window is closed, until you " +
			"stop it. It starts by itself when you log in only if you switch that on.",
		"It never runs anything other people sent, never reads your files, and carries nothing " +
			"to or from the ordinary internet: it connects only to computers of cmpute's " +
			"network, and to ones that say they are, to check.",
		"Whether running such a program is lawful where you live is for you to find out.",
	}
}

// A Gate stands between the program and the network. It is safe for concurrent use.
type Gate struct {
	file string
	now  func() time.Time

	mu       sync.Mutex
	agreed   bool
	declined time.Time     // when the owner last said no; zero if they did not
	changed  chan struct{} // closed and replaced with every answer
}

// Open reads the answer kept in the data directory dir, if there is one to this notice.
func Open(dir string, now func() time.Time) (*Gate, error) {
	g := &Gate{file: filepath.Join(dir, "consent"), now: now, changed: make(chan struct{})}
	text, err := os.ReadFile(g.file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	// The file names the notice that was agreed to. Anything else is no agreement.
	fields := strings.Fields(string(text))
	if version, err := strconv.Atoi(strings.Join(fields[:min(1, len(fields))], "")); err == nil && version == Version {
		g.agreed = true
	}
	return g, nil
}

// Agreed reports whether the owner agreed to the current notice.
func (g *Gate) Agreed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.agreed
}

// Declined reports whether the owner said no and has not agreed since.
func (g *Gate) Declined() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.agreed && !g.declined.IsZero()
}

// Agree records the owner's agreement, for this and later starts.
func (g *Gate) Agree() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.agreed {
		return nil
	}
	record := fmt.Sprintf("%d %s\n", Version, g.now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(g.file, []byte(record), 0o600); err != nil {
		return err
	}
	g.agreed = true
	g.answered()
	return nil
}

// Decline records that the owner said no. Nothing is kept of it: the next start asks again.
func (g *Gate) Decline() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.agreed {
		g.declined = g.now()
		g.answered()
	}
}

// answered wakes whoever waits; callers hold the lock.
func (g *Gate) answered() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// Wait returns nil once the owner has agreed. It gives up with ErrUnanswered when nobody answers
// within Patience, and with ErrDeclined when the owner said no and did not think again within
// Grace.
func (g *Gate) Wait(ctx context.Context) error {
	started := g.now()
	for {
		g.mu.Lock()
		agreed, declined, changed := g.agreed, g.declined, g.changed
		g.mu.Unlock()
		if agreed {
			return nil
		}
		left, gaveUp := Patience-g.now().Sub(started), ErrUnanswered
		if !declined.IsZero() {
			left, gaveUp = Grace-g.now().Sub(declined), ErrDeclined
		}
		if left <= 0 {
			return gaveUp
		}
		timer := time.NewTimer(left)
		select {
		case <-changed:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
		timer.Stop()
	}
}
