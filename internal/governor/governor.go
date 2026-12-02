// Package governor decides how much of this computer cmpute may use for other people. Every node
// gives the network a share of its connection and of its disk. The share is never nothing, and
// never so much that the person at the computer is held up: the governor watches how busy the
// machine is and how full its disk, and lets the node carry more while the machine is idle and
// less while it is in use.
//
// Traffic is counted in bytes handled for others, in and out together, and paid for from a
// balance that fills at the current rate. A request that finds the balance used up waits for a
// few seconds' worth of it and is refused beyond that, so a node at its limit becomes slow first
// and says no only when slowness would not do.
package governor

import (
	"math"
	"sync"
	"time"
)

// Limits are the two ends between which a node's share of traffic moves, in bytes per second.
type Limits struct {
	Busy int64 // while the machine is in use: the least every node gives
	Idle int64 // while the machine is idle
}

// Default is what a node gives unless its owner sets a limit. Nothing tells cmpute how fast a
// connection is, so the idle rate is one that a slow home connection still carries.
var Default = Limits{Busy: 128 << 10, Idle: 1 << 20}

// Capped returns the default limits with nothing above most bytes per second.
func Capped(most int64) Limits {
	return Limits{Busy: min(Default.Busy, most), Idle: most}
}

const (
	// A machine whose busiest processor spends up to idleLoad of its time on other programs
	// counts as idle, one from busyLoad on as in use; in between the share falls evenly.
	idleLoad = 0.10
	busyLoad = 0.40

	// rampUp is how far towards the idle rate the share may rise per measurement. It falls at
	// once: the person who starts working gets the machine back now, and the node takes its time
	// to trust that they left.
	rampUp = 0.1

	// burst is how many seconds of the rate may be handled at once after a quiet time.
	burst = 2 * time.Second

	// MaxWait is the longest a request is held back for the balance to recover.
	MaxWait = 5 * time.Second
)

// A Governor is safe for concurrent use.
type Governor struct {
	machine Machine
	limits  Limits
	now     func() time.Time

	mu       sync.Mutex
	share    float64   // from 0, the machine is in use, to 1, it is idle
	rate     float64   // bytes per second right now; 0 is no limit
	balance  float64   // bytes that may be handled now; negative while the node is ahead of its rate
	at       time.Time // when balance was last brought up to date
	carried  int64
	refused  int64
	load     float64
	measured bool
}

// New returns the governor of a node on machine. It starts at the busy rate and rises as
// measurements show the machine idle. A nil machine is one that cannot be measured.
func New(machine Machine, limits Limits, now func() time.Time) *Governor {
	limits.Busy = min(limits.Busy, limits.Idle)
	g := &Governor{machine: machine, limits: limits, now: now, rate: float64(limits.Busy), at: now()}
	g.balance = g.rate * burst.Seconds()
	return g
}

// Unlimited returns a governor that admits everything.
func Unlimited() *Governor {
	return &Governor{now: time.Now}
}

// settle brings the balance up to date; callers hold the lock.
func (g *Governor) settle() {
	now := g.now()
	if elapsed := now.Sub(g.at).Seconds(); elapsed > 0 {
		g.balance = min(g.rate*burst.Seconds(), g.balance+g.rate*elapsed)
	}
	g.at = now
}

// Measure looks at the machine once and sets the rate accordingly.
func (g *Governor) Measure() {
	if g.machine == nil {
		return
	}
	load, ok := g.machine.Load()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !ok {
		return // nothing to go by: the rate stays where it is
	}
	g.settle() // what passed so far is counted at the rate that held
	target := min(1, max(0, (busyLoad-load)/(busyLoad-idleLoad)))
	g.share = min(target, g.share+rampUp)
	g.load, g.measured = load, true
	g.rate = math.Round(float64(g.limits.Busy) + g.share*float64(g.limits.Idle-g.limits.Busy))
	g.balance = min(g.balance, g.rate*burst.Seconds())
}

// Admit asks whether n more bytes may be handled for others. With ok, the request goes ahead
// after wait; without, it is refused and nothing was counted.
func (g *Governor) Admit(n int) (wait time.Duration, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rate == 0 {
		g.carried += int64(n)
		return 0, true
	}
	g.settle()
	after := g.balance - float64(n)
	if after < 0 {
		wait = time.Duration(-after / g.rate * float64(time.Second))
		if wait > MaxWait {
			g.refused++
			return 0, false
		}
	}
	g.balance = after
	g.carried += int64(n)
	return wait, true
}

// Spend counts n bytes handled for a request that was admitted before: its answer, and what the
// node sent and received on its behalf. They are never refused, and later requests wait for them.
func (g *Governor) Spend(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.carried += int64(n)
	if g.rate == 0 {
		return
	}
	g.settle()
	g.balance -= float64(n)
}

// Ahead reports how long the node is ahead of its rate. Work nobody waits for holds off that long.
func (g *Governor) Ahead() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rate == 0 {
		return 0
	}
	g.settle()
	if g.balance >= 0 {
		return 0
	}
	return time.Duration(-g.balance / g.rate * float64(time.Second))
}

// State is what a governor allows and has seen, for the node's owner.
type State struct {
	Rate     int64   // bytes per second the node handles for others right now; 0 is no limit
	Limits   Limits  // the ends the rate moves between
	Load     float64 // the share of its time the busiest processor gave other programs, as last measured
	Measured bool    // whether this machine's load can be measured at all
	Carried  int64   // bytes handled for others since the node started
	Refused  int64   // requests turned away since then, because the balance was used up
}

// State reports the governor's current view.
func (g *Governor) State() State {
	g.mu.Lock()
	defer g.mu.Unlock()
	return State{
		Rate: int64(g.rate), Limits: g.limits, Load: g.load, Measured: g.measured,
		Carried: g.carried, Refused: g.refused,
	}
}

// What a node gives of its disk unless its owner sets a limit.
const (
	storageShare = 10       // a tenth of what is free
	StorageMost  = 10 << 30 // and never more than this
	storageKeep  = 1 << 30  // nor so much that less than this stays free, whatever the owner set
	storageBlind = 1 << 30  // where the disk cannot be measured
)

// Storage returns the rule for how many bytes of other people's sites a node may hold in dir,
// given how many it holds now. most is the limit the owner set, or 0 to let the machine decide.
// The rule follows the disk: it grows when room is made and shrinks as the disk fills, so that
// cmpute is never what fills it.
func Storage(machine Machine, dir string, most int64) func(used int64) int64 {
	return func(used int64) int64 {
		free, ok := machine.Free(dir)
		if !ok {
			if most > 0 {
				return most
			}
			return storageBlind
		}
		limit := most
		if limit == 0 {
			limit = min(StorageMost, (free+used)/storageShare)
		}
		return max(0, min(limit, used+free-storageKeep))
	}
}
