# cmpute

cmpute publishes and reads websites anonymously over a peer-to-peer network formed by the computers of its users. It is written in Go and uses the standard library only.

## What it does

- Every node relays requests for others through three hops (onion routing), so no relay learns both who asks and what is asked.
- A published site is split into encrypted blocks. Other nodes keep replicas of these blocks without being able to read them.
- Anyone who has a site's address can read it and can pin it, so that their node keeps the site in the network and follows its new versions.
- Sites are read in a confined browser window: a fresh browser profile whose every connection goes to the local cmpute gateway, which serves nothing but cmpute sites. Scripts are switched off and the profile is deleted afterwards.
- Before it first starts, cmpute shows what it will do on the computer (traffic, disk space, the open port) and waits for consent.
- A governor limits the traffic and disk space given to others. It gives more while the computer is idle.

## Requirements

- Go 1.27 or later to build and install.
- For the window: [Firefox](https://github.com/mozilla-firefox/firefox), LibreWolf or a browser based on [Chromium](https://github.com/chromium/chromium) (Google Chrome, Brave, Microsoft Edge). Firefox is preferred because its settings also switch scripts off inside the browser.
- A TCP port that other nodes can reach (26780 by default). Behind a router this port has to be forwarded to the computer. Until then the node relays and stores nothing for others, and can publish less.
- Starting at login and measuring how busy the computer is work on Linux only. On other systems the node always gives its lower traffic limit and a fixed amount of disk space.

## Install

```sh
go install github.com/SaibotiX/cmpute/cmd/cmpute@latest
```

## Usage

```sh
cmpute                          # open cmpute's window; cmpute is started if it is not running
cmpute open [ADDRESS]           # the same, and go to a site
cmpute start [flags]            # start cmpute in the background, without a window
cmpute stop                     # stop it
cmpute run [flags]              # run it in this terminal instead, until interrupted
cmpute status                   # show what it does on this computer and in the network
cmpute publish NAME DIRECTORY   # publish a directory as your site NAME
cmpute pin ADDRESS              # keep someone else's site alive
cmpute unpin ADDRESS            # stop keeping it alive
cmpute version                  # print the version
cmpute help                     # list all commands
```

There are no public seed nodes. The first start of a node therefore needs either the address of a node that already runs, or the public address of this node to start a network of its own:

```sh
cmpute run -seed 203.0.113.7:26780              # join through a known node
cmpute run -advertise 203.0.113.7:26780         # start a new network that others join through this node
```

Reading and publishing work once the node knows at least three contributors, which are nodes that others can reach. `cmpute status` shows how many are known.

Before cmpute starts for the first time, it says what it does on this computer and waits for you to agree, either in its window or by `cmpute run -agree`.

`cmpute publish` creates a key for a new site in `<data directory>/sites/NAME.key`. Whoever has that file can publish new versions of the site, so keep a copy. The site stays private until you give its address to someone.

## Configuration

`cmpute run` and `cmpute start` accept these flags. `cmpute run -h` lists them with their defaults.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-dir` | see below | Data directory. Every command accepts it. |
| `-network` | `main` | Name of the network to join. Any other name is a private network and needs its own data directory. |
| `-seed` | none | `host:port` (optionally `nodeid@host:port`) of a node to join through. May be repeated. |
| `-listen` | `:26780` | Address to accept other nodes on. |
| `-advertise` | none | Public `ip:port` of this node, when it differs from what other nodes observe. |
| `-storage` | a tenth of the free disk space, at most 10GiB | Most disk space for replicas of other people's sites, as a size like `10GiB`. |
| `-bandwidth` | 128KiB while the computer is in use, up to 1MiB while it is idle | Most traffic carried for others per second, in and out together. |
| `-allowance` | `256MiB` | What a node that nobody can reach may upload through this one per day. |
| `-gateway` | `127.0.0.1:26781` | Loopback address the window and the sites are served on. |
| `-agree` | off | Agree to what cmpute does on this computer without being asked. |

`cmpute open` also accepts `-browser PATH` to choose the browser.

The flags given to `run` or `start` are kept in `<data directory>/settings` and hold for every later start, including starts from the window or at login. A flag given with an empty value goes back to cmpute's own choice.

The data directory defaults to `$XDG_DATA_HOME/cmpute` or `~/.local/share/cmpute` on Linux and other Unix-like systems, following the XDG Base Directory Specification, and to the user configuration directory (`os.UserConfigDir()/cmpute`) on macOS and Windows. The control socket is created in `$XDG_RUNTIME_DIR` if it is set, otherwise in the data directory.

## Third-party

| Name | Link | License |
| --- | --- | --- |
| Chromium | https://github.com/chromium/chromium | BSD-3-Clause |
| Firefox | https://github.com/mozilla-firefox/firefox | MPL-2.0 |

## AI-generated

Every line of code in this repository, except the third-party components listed above, was generated by AI.

## Disclaimer

This project is not maintained. Issues, pull requests and questions will not be answered, and no updates are planned.
It is provided as is, without warranty of any kind. You use it entirely at your own risk and are solely responsible for how you use it, including compliance with all laws, terms of service and licenses that apply to you. SaibotiX accepts no liability for any damage, loss or legal consequence arising from its use.
Names of third-party projects, products and services are used only to identify them. This project is not affiliated with or endorsed by any of them.

## License

MIT, see [LICENSE](LICENSE). Third-party components keep their own licenses as listed above.
