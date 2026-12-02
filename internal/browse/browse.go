// Package browse opens cmpute in a web browser that has no way out of it. The browser runs on a
// profile made for the occasion whose every connection goes to the node's gateway as HTTP proxy,
// and the gateway serves nothing but cmpute sites. Whatever a page links to, embeds or tries
// behind the user's back, the request ends at the gateway. The profile is thrown away afterwards,
// so nothing that was read stays on disk.
package browse

import (
	"errors"
	"fmt"
	"html"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// A Browser is an installed web browser of one of the two families cmpute can confine.
type Browser struct {
	Path    string
	Firefox bool // otherwise a Chromium descendant
}

// Home is cmpute's own page as a confined browser reaches it.
const Home = "http://cmpute/"

// entryFile is the page in the profile that leads the browser to cmpute's window.
const entryFile = "enter.html"

// entry is that page: it sends the browser on to the link that makes it the owner's (see package
// window), which carries the code, and from there to cmpute's own page or to the site at address
// when one is given. The link is written into the profile, which only the owner can read, and
// not handed to the browser as an argument: the arguments of a running program are open to
// every user of the machine.
func entry(code, address string) string {
	link := Home + "enter?code=" + url.QueryEscape(code)
	if address != "" {
		link += "&address=" + url.QueryEscape(address)
	}
	link = html.EscapeString(link)
	return "<!doctype html>\n<meta charset=\"utf-8\"><title>cmpute</title>\n" +
		"<meta http-equiv=\"refresh\" content=\"0; url=" + link + "\">\n" +
		"<p><a href=\"" + link + "\">Open cmpute</a></p>\n"
}

// The program names browsers are installed under, in order of preference. Firefox comes first:
// its settings also switch scripts off inside the browser itself.
var (
	firefoxes = []string{"firefox", "firefox-esr", "librewolf"}
	chromiums = []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "brave-browser", "microsoft-edge"}
)

// Find returns the first installed browser. look resolves a program name like exec.LookPath.
func Find(look func(name string) (string, error)) (Browser, error) {
	for _, name := range firefoxes {
		if path, err := look(name); err == nil {
			return Browser{Path: path, Firefox: true}, nil
		}
	}
	for _, name := range chromiums {
		if path, err := look(name); err == nil {
			return Browser{Path: path}, nil
		}
	}
	return Browser{}, errors.New("no Firefox or Chromium-based browser was found; name one with -browser")
}

// At describes the browser at a path the user named.
func At(path string) Browser {
	name := strings.ToLower(filepath.Base(path))
	firefox := false
	for _, family := range firefoxes {
		firefox = firefox || strings.Contains(name, strings.TrimSuffix(family, "-esr"))
	}
	return Browser{Path: path, Firefox: firefox}
}

// Command prepares an empty profile directory and returns the command that opens cmpute's window
// in the browser, confined to the gateway at the given "host:port". code lets the browser in;
// with an address it goes on to that site.
func (b Browser) Command(profile, gateway, code, address string) (*exec.Cmd, error) {
	host, port, err := net.SplitHostPort(gateway)
	if err != nil {
		return nil, fmt.Errorf("the gateway address %q is not host:port", gateway)
	}
	page, err := filepath.Abs(filepath.Join(profile, entryFile))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(page, []byte(entry(code, address)), 0o600); err != nil {
		return nil, err
	}
	link := (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(page), "/")}).String()
	if b.Firefox {
		settings := fmt.Sprintf(firefoxSettings, host, port, host, port, Home)
		if err := os.WriteFile(filepath.Join(profile, "user.js"), []byte(settings), 0o600); err != nil {
			return nil, err
		}
		return exec.Command(b.Path, "--no-remote", "--new-instance", "--profile", profile, link), nil
	}
	return exec.Command(b.Path,
		"--user-data-dir="+profile,
		"--proxy-server=http://"+net.JoinHostPort(host, port),
		"--proxy-bypass-list=<-loopback>",                       // nothing bypasses the proxy, the machine's own services included
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE "+host, // no name is ever looked up
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-domain-reliability",
		"--disable-sync",
		"--disable-default-apps",
		"--no-pings",
		"--no-first-run",
		"--no-default-browser-check",
		"--incognito",
		link,
	), nil
}

// firefoxSettings is the user.js of a confined profile. The first block is the confinement
// itself; the second closes the side doors a browser opens on its own; the rest keeps Firefox
// from asking questions and from phoning home, which would only produce refused requests.
const firefoxSettings = `// Written by cmpute. Every connection goes to the gateway; nothing bypasses it.
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", %q);
user_pref("network.proxy.http_port", %s);
user_pref("network.proxy.ssl", %q);
user_pref("network.proxy.ssl_port", %s);
user_pref("network.proxy.no_proxies_on", "");
user_pref("network.proxy.allow_hijacking_localhost", true);
user_pref("network.proxy.failover_direct", false);

user_pref("media.peerconnection.enabled", false);
user_pref("network.trr.mode", 5);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.dns.disablePrefetchFromHTTPS", true);
user_pref("network.prefetch-next", false);
user_pref("network.predictor.enabled", false);
user_pref("network.http.speculative-parallel-limit", 0);
user_pref("browser.urlbar.speculativeConnect.enabled", false);
user_pref("javascript.enabled", false);
user_pref("keyword.enabled", false);
user_pref("browser.search.suggest.enabled", false);
user_pref("browser.fixup.domainsuffixwhitelist.cmpute", true);
user_pref("dom.security.https_only_mode", false);
user_pref("dom.security.https_first", false);

user_pref("browser.startup.homepage", %q);
user_pref("browser.startup.page", 1);
user_pref("browser.newtabpage.enabled", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("app.normandy.enabled", false);
user_pref("app.update.auto", false);
user_pref("extensions.update.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.safebrowsing.downloads.remote.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
`
