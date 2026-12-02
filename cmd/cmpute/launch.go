package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/browse"
	"github.com/SaibotiX/cmpute/internal/control"
	"github.com/SaibotiX/cmpute/internal/site"
)

const (
	startTimeout = 20 * time.Second // for a started program to answer
	stopTimeout  = 20 * time.Second // for a stopped one to be gone

	// maxLog is the size beyond which a program's log begins anew at its next start; the one
	// before is kept as log.old.
	maxLog = 1 << 20
)

// launch starts `cmpute run` with the given arguments as a process of its own, which outlives
// this one and the terminal it was started from. It returns once the program is past starting:
// it waits for its owner's agreement, or its node runs. A program that ends before that is an
// error that carries what the program said.
//
// What the program prints goes to the file "log" in its data directory. Each start writes on
// after the last: two starts at the same moment, of which one finds the directory taken, then
// cannot empty the file the other writes to.
func launch(ctx context.Context, dir string, runArgs []string) (control.Status, error) {
	self, err := os.Executable()
	if err != nil {
		return control.Status{}, fmt.Errorf("cannot tell where its own program is, to start it: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return control.Status{}, err
	}
	logPath := filepath.Join(dir, "log")
	if info, err := os.Stat(logPath); err == nil && info.Size() > maxLog {
		os.Rename(logPath, logPath+".old")
	}
	output, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return control.Status{}, err
	}
	defer output.Close() // the started process keeps its own handle
	before, err := output.Seek(0, io.SeekEnd)
	if err != nil {
		return control.Status{}, err
	}
	said := func() string {
		text, _ := os.ReadFile(logPath)
		return strings.TrimSpace(string(text[min(int64(len(text)), before):]))
	}
	program := exec.Command(self, append([]string{"run"}, runArgs...)...)
	program.Stdout, program.Stderr = output, output
	detach(program)
	if err := program.Start(); err != nil {
		return control.Status{}, fmt.Errorf("could not be started: %w", err)
	}
	exited := make(chan struct{})
	go func() {
		program.Wait()
		close(exited)
	}()
	client := control.NewClient(dir)
	limit := time.After(startTimeout)
	var last *control.Status
	for {
		select {
		case <-exited:
			return control.Status{}, fmt.Errorf("did not start. It said:\n%s", said())
		case <-limit:
			if last != nil {
				return *last, nil // it answers and is still on its way up
			}
			return control.Status{}, fmt.Errorf("was started and has not answered for %v; what it printed is in %s", startTimeout, logPath)
		case <-ctx.Done():
			return control.Status{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
			if s, err := client.Status(ctx); err == nil {
				if last = &s; !s.Starting {
					return s, nil
				}
			}
		}
	}
}

func start(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseRun(args, stderr) // what run would refuse is refused here, where the person sees it
	if err != nil {
		return err
	}
	if _, err := control.NewClient(o.dir).Status(ctx); !errors.Is(err, control.ErrNotRunning) {
		return fmt.Errorf("already running for %s", o.dir)
	}
	s, err := launch(ctx, o.dir, args[1:])
	switch {
	case err != nil:
		return err
	case s.Waiting:
		fmt.Fprintln(stdout, "cmpute is ready, and waits for you to agree to what it does on this computer.")
		fmt.Fprintln(stdout, `"cmpute open" shows its window, where it says what that is. Without an answer it`)
		fmt.Fprintln(stdout, "ends again in ten minutes.")
	case s.Starting:
		fmt.Fprintln(stdout, `cmpute is starting in the background. "cmpute status" shows how far it is.`)
	default:
		fmt.Fprintln(stdout, `cmpute runs in the background. "cmpute status" shows what it does, "cmpute stop" stops it.`)
	}
	return nil
}

func stop(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set, dir := flags(args, stderr)
	if _, err := parse(set, args, 0, 0, "stop"); err != nil {
		return err
	}
	client := control.NewClient(*dir)
	if err := client.Stop(ctx); err != nil {
		return err
	}
	if !gone(ctx, client, stopTimeout) {
		return fmt.Errorf("told to stop, and still answers after %v", stopTimeout)
	}
	fmt.Fprintln(stdout, "cmpute has stopped.")
	return nil
}

// gone waits until no program answers commands any more, and reports whether it got there. A
// program that answers with an error, or not in time, is still there.
func gone(ctx context.Context, client *control.Client, within time.Duration) bool {
	limit := time.After(within)
	for {
		if _, err := client.Status(ctx); errors.Is(err, control.ErrNotRunning) {
			return true
		}
		select {
		case <-limit:
			return false
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// open shows cmpute's window: a web browser that reaches cmpute and nothing else, on the
// program's own page or on a site. The program is started first if it is not running, the way
// it was last told to run. When the window is closed, the program goes on or stops, as its owner
// chose; the program sees to that itself.
func open(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set, dir := flags(args, stderr)
	program := set.String("browser", "", "the `path` of the Firefox or Chromium-based browser to use")
	arguments, err := parse(set, args, 0, 1, "open [ADDRESS]")
	if err != nil {
		return err
	}
	address := ""
	if len(arguments) == 1 {
		parsed, err := site.ParseAddress(arguments[0])
		if err != nil {
			return err
		}
		address = parsed.String()
	}
	// Without a browser there is no window, and then nothing is started for one either.
	browser := browse.At(*program)
	if *program == "" {
		if browser, err = browse.Find(exec.LookPath); err != nil {
			return err
		}
	}

	client := control.NewClient(*dir)
	if _, err := client.Status(ctx); errors.Is(err, control.ErrNotRunning) {
		fmt.Fprintln(stdout, "Starting cmpute.")
		if _, err := launch(ctx, *dir, []string{"-dir", *dir}); err != nil {
			// Two windows asked for at the same moment start two programs, and one of them finds
			// the directory taken. The window is then for the program that runs.
			if _, other := client.Status(ctx); other != nil {
				return err
			}
		}
	}
	return show(ctx, client, browser, address, filepath.Join(*dir, "log"), stdout)
}

// show opens the window and waits until it is closed or the program has gone, and says what
// became of the program. The window is the connection this command holds to the program: while
// it lasts, the program knows that it is being looked at.
func show(ctx context.Context, client *control.Client, browser browse.Browser, address, logPath string, stdout io.Writer) error {
	window, err := client.Open(ctx)
	if err != nil {
		return err
	}
	defer window.Close()
	// The profile lives only as long as the browser: what was read leaves no trace on disk.
	profile, err := os.MkdirTemp("", "cmpute-window-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profile)
	command, err := browser.Command(profile, window.Gateway, window.Code, address)
	if err != nil {
		return err
	}
	var complaints tail
	command.Stderr = &complaints
	gather(command)
	fmt.Fprintf(stdout, "Opening cmpute's window in %s, which reaches cmpute and nothing else.\n", filepath.Base(browser.Path))
	if err := command.Start(); err != nil {
		return fmt.Errorf("%s could not be started: %w", browser.Path, err)
	}
	closed := make(chan struct{})
	go func() {
		command.Wait()
		close(closed)
	}()

	select {
	case <-closed:
	case <-ctx.Done(): // interrupted, or the terminal was closed: the window goes like any other
		disband(command)
		<-closed
	case <-window.Gone:
		disband(command)
		<-closed
		switch last, told := window.Last(); {
		case !told:
			return fmt.Errorf("has gone without a word; what it printed is in %s", logPath)
		case last.Failed != "":
			return fmt.Errorf("could not start: %s", last.Failed)
		case last.Waiting:
			fmt.Fprintln(stdout, "cmpute has stopped: it does not start until you agree to what it does on this computer.")
		default:
			fmt.Fprintln(stdout, "cmpute has stopped.")
		}
		return nil
	}

	// The window is closed. What becomes of the program now is its owner's choice, which may
	// have been made in the window a moment ago; the program keeps it and says what it does.
	after, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	before, _ := client.Status(after) // for the words only
	left, err := window.Leave(after)
	switch {
	case errors.Is(err, control.ErrNotRunning):
		fmt.Fprintln(stdout, "cmpute has stopped.")
		return nil
	case err != nil:
		return err
	case left.Stopping && !gone(after, client, stopTimeout):
		return fmt.Errorf("was to stop with its window, and still answers after %v", stopTimeout)
	}
	var unseen error
	if !left.Entered && ctx.Err() == nil {
		unseen = fmt.Errorf("%s ended without showing cmpute's window%s", browser.Path, complaints.said())
	}
	switch {
	case before.Failed != "":
		return fmt.Errorf("could not start: %s", before.Failed)
	case left.Stopping && before.Waiting:
		fmt.Fprintln(stdout, "cmpute has stopped: it does not start until you agree to what it does on this computer.")
	case left.Stopping:
		fmt.Fprintln(stdout, "cmpute has stopped: it runs only while its window is open.")
	case before.Waiting:
		fmt.Fprintln(stdout, "cmpute still waits for you to agree to what it does on this computer.")
	default:
		fmt.Fprintln(stdout, `cmpute keeps running. "cmpute stop" stops it.`)
	}
	return unseen
}

// A tail keeps the end of what a program printed, to be shown when the program failed.
type tail struct {
	mu   sync.Mutex
	text []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.text = append(t.text, p...)
	t.text = t.text[max(0, len(t.text)-2000):]
	return len(p), nil
}

// said returns what was kept as the end of a sentence, or nothing.
func (t *tail) said() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if text := strings.TrimSpace(string(t.text)); text != "" {
		return ". It said:\n" + text
	}
	return ""
}
