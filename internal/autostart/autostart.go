// Package autostart makes a program start when its owner logs in to their desktop, and undoes
// that. It writes what the desktop itself provides for the purpose: an entry in the user's
// autostart directory, as the Desktop Application Autostart and Desktop Entry specifications
// define it. Nothing is installed system-wide, and the desktop's own settings show the entry
// and can switch it off.
package autostart

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// An Entry is one program in one user's autostart directory.
type Entry struct {
	file    string
	command []string
}

// For returns the entry named name of the current user, which runs command.
func For(name string, command []string) Entry {
	config, err := os.UserConfigDir()
	if err != nil {
		return Entry{command: command} // a user without a home has no desktop to log in to
	}
	return At(config, name, command)
}

// At returns the entry named name below the configuration directory config.
func At(config, name string, command []string) Entry {
	return Entry{file: filepath.Join(config, "autostart", name+".desktop"), command: command}
}

// Supported reports whether this system has an autostart directory cmpute knows how to use.
// That is Linux only; on other systems Enable refuses.
func (e Entry) Supported() bool { return runtime.GOOS == "linux" && e.file != "" }

// Enabled reports whether the program starts at login: the entry exists and the desktop's own
// settings have not switched it off.
func (e Entry) Enabled() bool {
	text, err := os.ReadFile(e.file)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(text), "\n") {
		switch strings.ReplaceAll(strings.ToLower(line), " ", "") {
		case "hidden=true", "x-gnome-autostart-enabled=false":
			return false
		}
	}
	return true
}

// Enable makes the program start at login from now on.
func (e Entry) Enable() error {
	if !e.Supported() {
		return fmt.Errorf("starting at login is not supported on %s", runtime.GOOS)
	}
	if len(e.command) == 0 || !filepath.IsAbs(e.command[0]) {
		return errors.New("the program to start at login has to be named by its full path")
	}
	// Desktops look for the program before they read the percent signs of its path as written
	// here, and so do not find it. Arguments are not affected.
	if strings.Contains(e.command[0], "%") {
		return errors.New("a program at a path with a percent sign cannot be started at login; move it")
	}
	var exec []string
	for _, argument := range e.command {
		quoted, err := quote(argument)
		if err != nil {
			return err
		}
		exec = append(exec, quoted)
	}
	entry := "[Desktop Entry]\n" +
		"Type=Application\n" +
		"Name=" + strings.TrimSuffix(filepath.Base(e.file), ".desktop") + "\n" +
		"Exec=" + strings.Join(exec, " ") + "\n" +
		"Terminal=false\n" +
		"X-GNOME-Autostart-enabled=true\n"
	if err := os.MkdirAll(filepath.Dir(e.file), 0o700); err != nil {
		return err
	}
	return os.WriteFile(e.file, []byte(entry), 0o600)
}

// Disable makes the program no longer start at login.
func (e Entry) Disable() error {
	if err := os.Remove(e.file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// quote writes one argument of a command line the way a desktop entry's Exec key wants it:
// between double quotes, with the characters a shell would act on escaped, the backslashes of
// that escaping doubled once more because the value is a string of the entry file, and a percent
// sign doubled because a single one starts a field code.
func quote(argument string) (string, error) {
	var quoted strings.Builder
	quoted.WriteByte('"')
	for _, c := range argument {
		switch {
		case c < ' ' || c == 0x7f:
			return "", fmt.Errorf("a program at a path with control characters (%q) cannot be started at login", argument)
		case c == '\\':
			quoted.WriteString(`\\\\`)
		case c == '"' || c == '`' || c == '$':
			quoted.WriteString(`\\`)
			quoted.WriteRune(c)
		case c == '%':
			quoted.WriteString("%%")
		default:
			quoted.WriteRune(c)
		}
	}
	quoted.WriteByte('"')
	return quoted.String(), nil
}
