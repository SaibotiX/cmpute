package governor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// A Machine is the computer a node runs on, as far as the governor looks at it.
type Machine interface {
	// Load reports which share of its time, from 0 to 1, the busiest processor spent on other
	// programs since the previous call, or since the machine started when there was none. ok is
	// false when that cannot be told, as on a system where cmpute has no way to measure it.
	//
	// It is the busiest processor and not their average, because a person at work rarely keeps
	// all of them busy: one video call on sixteen processors is a few percent of the machine.
	Load() (busy float64, ok bool)

	// Free reports how many bytes the file system holding dir has left for this user. ok is
	// false when that cannot be told.
	Free(dir string) (bytes int64, ok bool)
}

// Procfs returns the machine described by a Linux proc file system mounted at root. Where there
// is none, the machine's load cannot be told and the node stays at its busy rate.
func Procfs(root string) Machine {
	return &procfs{root: root, processors: map[string]ticks{}}
}

// ticks are the clock ticks a processor has spent since the machine started, and how many of
// them idle or waiting for a disk.
type ticks struct{ total, idle uint64 }

type procfs struct {
	root string

	mu         sync.Mutex
	processors map[string]ticks // by name, as read at the previous call
	self       uint64           // this process's own ticks then
}

func (m *procfs) Load() (busy float64, ok bool) {
	processors, okStat := processorTicks(filepath.Join(m.root, "stat"))
	self, okSelf := ownTicks(filepath.Join(m.root, "self", "stat"))
	if !okStat || !okSelf {
		return 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	before, own := m.processors, self-m.self
	backwards := self < m.self
	m.processors, m.self = processors, self
	if backwards {
		return 0, false
	}
	for name, now := range processors {
		then := before[name] // zero for a processor not seen before: counted since the start
		if now.total <= then.total || now.idle < then.idle {
			continue // no time passed on it, or its counters ran backwards
		}
		passed, idled := now.total-then.total, now.idle-then.idle
		// What was neither idle nor this process's own was other programs'. This process's time
		// is taken off whichever processor is looked at, since nothing tells where it ran: a
		// node must not mistake its own work for its owner's.
		others := float64(passed) - float64(idled) - float64(own)
		busy, ok = max(busy, min(1, max(0, others/float64(passed)))), true
	}
	return busy, ok
}

func (m *procfs) Free(dir string) (int64, bool) { return freeBytes(dir) }

// processorTicks reads proc's stat file: a line per processor, named cpu0, cpu1 and so on.
func processorTicks(path string) (map[string]ticks, bool) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	processors := map[string]ticks{}
	for _, line := range strings.Split(string(text), "\n") {
		fields := strings.Fields(line)
		// cpuN user nice system idle iowait irq softirq steal: later columns repeat earlier ones.
		// The line named just "cpu" is the sum of the others.
		if len(fields) < 9 || len(fields[0]) < 4 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		var t ticks
		for i, field := range fields[1:9] {
			count, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				return nil, false
			}
			t.total += count
			if i == 3 || i == 4 {
				t.idle += count
			}
		}
		processors[fields[0]] = t
	}
	return processors, len(processors) > 0
}

// ownTicks reads the processor time this process used, in user and in system mode, from its own
// stat file. The process name, which may contain anything, ends at the last parenthesis.
func ownTicks(path string) (uint64, bool) {
	text, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	end := strings.LastIndexByte(string(text), ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(string(text[end+1:]))
	if len(fields) < 13 { // state is the third field of the file; utime and stime are 14 and 15
		return 0, false
	}
	user, errUser := strconv.ParseUint(fields[11], 10, 64)
	system, errSystem := strconv.ParseUint(fields[12], 10, 64)
	return user + system, errUser == nil && errSystem == nil
}
