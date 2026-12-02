package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
)

// What a node is told on the command line is its owner's decision about that node: which network
// it belongs to, how it is reached, how much it gives. It is kept in the data directory and holds
// for every later start, whoever starts the node: its owner at a terminal, cmpute's window, or
// the desktop at login. A start that could not know it would fall back to giving more than the
// owner allowed.

// kept names the flags of run and start that are such decisions.
var kept = []string{"network", "seed", "listen", "advertise", "gateway", "storage", "bandwidth", "allowance"}

// settings holds, per flag, the values a node was told.
type settings map[string][]string

func settingsFile(dir string) string { return filepath.Join(dir, "settings") }

// loadSettings reads what the node in dir was told at earlier starts; nothing, if it is new.
func loadSettings(dir string) (settings, error) {
	text, err := os.ReadFile(settingsFile(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return settings{}, nil
	}
	if err != nil {
		return nil, err
	}
	told := settings{}
	if err := json.Unmarshal(text, &told); err != nil {
		return nil, usagef("%s is damaged (%v); delete it and tell the node again how to run", settingsFile(dir), err)
	}
	return told, nil
}

// save keeps the settings in the node's data directory.
func (s settings) save(dir string) error {
	text, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsFile(dir), append(text, '\n'), 0o600)
}

// remember merges what a command line says into what the node was told before. A flag that is
// given replaces what was kept, and one given an empty value goes back to cmpute's own choice;
// every other flag is set to what was kept, as if it had been given. It returns what holds now.
func remember(set *flag.FlagSet, dir string, told settings) (settings, error) {
	given := map[string]bool{}
	set.Visit(func(f *flag.Flag) { given[f.Name] = true })
	now := settings{}
	for _, name := range kept {
		switch f := set.Lookup(name); {
		case given[name]:
			values := []string{f.Value.String()}
			if list, ok := f.Value.(*seedList); ok {
				values = *list
			}
			for _, value := range values {
				if value != "" {
					now[name] = append(now[name], value)
				}
			}
		case len(told[name]) > 0:
			for _, value := range told[name] {
				if err := set.Set(name, value); err != nil {
					return nil, usagef("%s holds a value for -%s that cannot be used (%v); give the flag anew", settingsFile(dir), name, err)
				}
			}
			now[name] = told[name]
		}
	}
	return now, nil
}

// entryName is the name of the entry that starts the node of a data directory at login. Every
// directory has its own, so that one node's choice never changes another's.
func entryName(dir string) string {
	if standard, err := filepath.Abs(defaultDir()); err == nil && standard == dir {
		return "cmpute"
	}
	sum := sha256.Sum256([]byte(dir))
	return "cmpute-" + hex.EncodeToString(sum[:4])
}
