package control

import (
	"fmt"

	"github.com/SaibotiX/cmpute/internal/onion"
	"github.com/SaibotiX/cmpute/internal/size"
)

// Lines says in words what the node is doing, as pairs of a label and a sentence. The cmpute
// command prints them and cmpute's window shows them, so that both say the same.
func (s Status) Lines() [][2]string {
	switch {
	case s.Waiting:
		return [][2]string{{"state", "not started: cmpute waits for you to agree to what it does on this computer (cmpute open)"}}
	case s.Failed != "":
		return [][2]string{{"state", "not running: cmpute could not start: " + s.Failed}}
	case s.Starting:
		return [][2]string{{"state", "starting"}}
	}

	role := "contributor: other nodes reach this one at " + s.Address + ", so it relays and stores for the network"
	switch {
	case !s.Reachable && s.Address == "":
		role = "not a contributor yet: no other node has told this one its address"
	case !s.Reachable && s.Relays == 0:
		role = "not a contributor yet: no other node has connected to this one at " + s.Address
	case !s.Reachable:
		role = "not a contributor: no other node reaches this one at " + s.Address + ", so it relays and stores " +
			"nothing and may publish less. Behind a router, forward that TCP port to this computer."
	}

	peers := fmt.Sprintf("%d contributors known", s.Relays)
	if s.Relays == 1 {
		peers = "1 contributor known"
	}
	if s.Relays < onion.Hops {
		peers += fmt.Sprintf("; %d are needed before anything can be read or published", onion.Hops)
	}

	giving := size.Round(s.Giving.Rate) + " of traffic a second for others right now"
	switch {
	case s.Giving.Rate == 0:
		giving = "any amount of traffic for others"
	case !s.Giving.Measured:
		giving += ": how busy this computer is cannot be measured here, so the node stays at its least"
	case s.Giving.Limits.Busy != s.Giving.Limits.Idle:
		giving += fmt.Sprintf(", with other programs using %.0f%% of the busiest processor (%s when in use, %s when idle)",
			100*s.Giving.Load, size.Round(s.Giving.Limits.Busy), size.Round(s.Giving.Limits.Idle))
	}

	storing := fmt.Sprintf("%d sites for the network, %s", s.StoredSites, size.Round(s.StoredBytes))
	if s.StoredSites == 1 {
		storing = "1 site for the network, " + size.Round(s.StoredBytes)
	}
	if !s.Unlimited {
		storing += " of at most " + size.Round(s.StoredLimit)
	}
	if !s.Reachable && s.StoredSites > 0 {
		storing += "; kept from when other nodes reached this one, and given up after a day without"
	}

	carried := size.Round(s.Giving.Carried) + " for others since the node started"
	switch s.Giving.Refused {
	case 0:
	case 1:
		carried += "; 1 request turned away at the limit"
	default:
		carried += fmt.Sprintf("; %d requests turned away at the limit", s.Giving.Refused)
	}

	stay := map[string]string{
		StayWindow:     "only while its window is open",
		StayBackground: "until you stop it (cmpute stop)",
		StayLogin:      "until you stop it, and it starts whenever you log in",
	}[s.Stay]

	lines := [][2]string{
		{"network", s.Network},
		{"role", role},
		{"peers", peers},
		{"giving", giving},
		{"carried", carried},
		{"storing", storing},
		{"running", stay},
	}
	if s.Problem != "" {
		lines = append(lines, [2]string{"problem", s.Problem})
	}
	return lines
}
