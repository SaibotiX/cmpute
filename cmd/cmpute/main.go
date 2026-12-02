// Command cmpute runs a node of the cmpute network and lets its owner publish, pin and read
// sites.
//
// The files follow what the program is to its owner: run.go is the node itself, launch.go keeps
// it running in the background and opens its window, owner.go holds the commands that ask a
// running node for something.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"syscall"
)

const usage = `cmpute - publish and read sites anonymously

  cmpute                         open cmpute's window; cmpute is started if it is not running
  cmpute open [ADDRESS]          the same, and go to a site
  cmpute start [flags]           start cmpute in the background, without a window
  cmpute stop                    stop it
  cmpute run [flags]             run it in this terminal instead, until interrupted
  cmpute status                  show what it does on this computer and in the network
  cmpute publish NAME DIRECTORY  publish a directory as your site NAME
  cmpute pin ADDRESS             keep someone else's site alive
  cmpute unpin ADDRESS           stop keeping it alive
  cmpute version

Every command accepts -dir to choose the data directory; "cmpute run -h" lists the flags of
run and start. Before it starts for the first time, cmpute says what it does on this computer
and waits for you to agree: in its window, or by "cmpute run -agree".
`

func main() {
	// A closed terminal ends a command as an interrupt does: in order. A window is then closed
	// like any other, and a node run in the terminal leaves the network properly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one command line and returns the exit status.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		args = []string{"open"} // started without a word, as by a double click: show the window
	}
	commands := map[string]func(context.Context, []string, io.Writer, io.Writer) error{
		"open":    open,
		"start":   start,
		"stop":    stop,
		"run":     runNode,
		"status":  status,
		"publish": publish,
		"pin":     pin,
		"unpin":   pin,
	}
	switch command := args[0]; {
	case command == "version":
		fmt.Fprintln(stdout, "cmpute", version())
		return 0
	case command == "help" || command == "-h" || command == "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case commands[command] == nil:
		fmt.Fprintf(stderr, "cmpute: there is no command %q\n\n%s", command, usage)
		return 2
	default:
		err := commands[command](ctx, args, stdout, stderr)
		switch {
		case err == nil:
			return 0
		case errors.Is(err, flag.ErrHelp):
			return 0
		case errors.As(err, new(usageError)):
			fmt.Fprintf(stderr, "cmpute: %v\n", err)
			return 2
		default:
			fmt.Fprintf(stderr, "cmpute: %v\n", err)
			return 1
		}
	}
}

// Errors are printed after the program's name: they are worded to read on from "cmpute: ".

// A usageError is a mistake in the command line itself.
type usageError struct{ error }

func usagef(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

// version is the module version Go recorded at build time: a version tag, or a pseudo-version
// that describes the commit.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(unknown version)"
}

// flags starts the flag set of a command with the flag all commands share.
func flags(args []string, stderr io.Writer) (*flag.FlagSet, *string) {
	set := flag.NewFlagSet("cmpute "+args[0], flag.ContinueOnError)
	set.SetOutput(stderr)
	return set, set.String("dir", defaultDir(), "the data `directory`")
}

// parse reads a command's flags, which may stand before, between or after its arguments, and
// returns the arguments, insisting on their number.
func parse(set *flag.FlagSet, args []string, least, most int, synopsis string) ([]string, error) {
	var arguments []string
	for rest := args[1:]; ; {
		if err := set.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err}
		}
		if set.NArg() == 0 {
			break
		}
		arguments = append(arguments, set.Arg(0))
		rest = set.Args()[1:]
	}
	if len(arguments) < least || len(arguments) > most {
		return nil, usagef("usage: cmpute %s", synopsis)
	}
	return arguments, nil
}

// defaultDir is where a node keeps its data unless told otherwise.
func defaultDir() string {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		if data := os.Getenv("XDG_DATA_HOME"); data != "" {
			return filepath.Join(data, "cmpute")
		}
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, ".local", "share", "cmpute")
		}
	}
	if config, err := os.UserConfigDir(); err == nil {
		return filepath.Join(config, "cmpute")
	}
	return "cmpute-data"
}
