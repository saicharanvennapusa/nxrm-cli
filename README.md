# nxrm

A command-line front door to [Sonatype Nexus Repository](https://www.sonatype.com/products/sonatype-nexus-repository).

Sign in through your browser, then let `nxrm` write your client configuration for
you — with the credential in the right file, which is the part people usually get
wrong.

```console
$ nxrm login
Nexus URL: localhost:8081

Opening your browser to sign in…
Enter this code when prompted:  4F2A

✓ Signed in as jsmith
✓ Token saved to /Users/jsmith/.nxrm/config

$ nxrm setup npm

✓ Created /Users/jsmith/work/myapp/.npmrc
✓ Created /Users/jsmith/.npmrc
✓ Registry  http://localhost:8081/repository/npm-group/
✓ Repository npm-group (group)
```

## Why

Configuring npm against a private registry means hand-editing `.npmrc` with a
base64 credential, and the natural mistake is to put the token in the project
file — where git will happily commit it. `nxrm setup npm` splits the two:

| File | Contents | Committed? |
|---|---|---|
| `./.npmrc` | registry URL only | **yes** — your team inherits the registry |
| `~/.npmrc` | your credential | **never** |

Both files are updated in place, so existing settings and other registries are
preserved.

It also stores a **user token**, not your password, and never a password on disk.

## Install

### With Go

```bash
go install github.com/saicharanvennapusa/nxrm-cli/cmd/nxrm@latest
```

The binary lands in `$(go env GOPATH)/bin` — usually `~/go/bin`. If `nxrm` is
not found afterwards, that directory is not on your `PATH`:

```bash
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

### From a release

Download the binary for your platform from the
[releases page](https://github.com/saicharanvennapusa/nxrm-cli/releases), then:

```bash
chmod +x nxrm-darwin-arm64
sudo mv nxrm-darwin-arm64 /usr/local/bin/nxrm
```

On macOS, a binary downloaded from the internet is quarantined by Gatekeeper and
refuses to run with "cannot be opened because the developer cannot be verified".
Clear it with:

```bash
xattr -d com.apple.quarantine /usr/local/bin/nxrm
```

### From source

```bash
git clone https://github.com/saicharanvennapusa/nxrm-cli
cd nxrm-cli
go build -o nxrm ./cmd/nxrm
```

There are no external dependencies — the standard library only — so this builds
on a bare machine with nothing but a Go toolchain.

## Commands

```
nxrm login       Sign in through your browser; store a token, not a password
nxrm logout      Delete the stored credential
nxrm setup npm   Write .npmrc for a Nexus npm registry
nxrm version     Print the version
```

Run `nxrm <command> --help` for flags.

### `nxrm login`

```bash
nxrm login                                   # prompts for the URL, remembers it
nxrm login --url https://nexus.acme.com
nxrm login --no-browser                      # headless machines and SSH sessions
nxrm login --status                          # who am I signed in as?
```

The URL is asked for once and remembered in `~/.nxrm/config` (mode `0600`).

A bare host defaults to `https://`, except on loopback: `localhost:8081` is
treated as `http://`, because a local Nexus serves plain HTTP. Lookalikes such as
`localhost.example.com` are **not** treated as local, so a credential is never
downgraded to cleartext for a remote host.

### `nxrm setup npm`

```bash
nxrm setup npm                               # the split above; the default
nxrm setup npm --repo npm-group              # skip the repository prompt
nxrm setup npm --print                       # show what would change, write nothing
nxrm setup npm --user-only                   # credential only; leave the project alone
nxrm setup npm --project-only                # registry only; no credential anywhere
nxrm setup npm --all-in-project              # both in ./.npmrc (throwaway dirs)
nxrm setup npm --repo npm-group --ci NPM_AUTH
```

`--print` is worth using first — it shows both files and both sets of lines, with
the credential masked, and changes nothing.

#### CI

`--ci NPM_AUTH` writes a project `.npmrc` that reads the credential from the
environment instead of embedding it, so the file is safe to commit:

```ini
//nexus.acme.com/repository/npm-group/:_auth=${NPM_AUTH}
```

The command then prints the value to store in your CI secrets. Note that it is
the **base64 of `nameCode:passCode`**, not the raw token — npm expects a
pre-encoded Basic credential here, and storing the raw token produces an opaque
`400` from Nexus that is genuinely unpleasant to diagnose.

If the variable is unset at build time, npm sends the literal text
`Basic ${NPM_AUTH}`. Nexus rejects it with `400 Malformed Authorization header`
and returns an HTML error page — but npm treats that body as data, prints a few
unreadable bytes, and **exits 0**. Verified against npm 11.12.1 and Nexus 3.96.0:

```console
$ npm whoami
4???^AD?
$ echo $?
0
```

A build that never authenticated therefore looks like a build that passed. Guard
the job explicitly rather than relying on npm's exit code:

```bash
test -n "$NPM_AUTH" || { echo "NPM_AUTH is not set"; exit 1; }
```

#### A warning you can ignore

npm prints this on every command once the credential is in place:

```
npm warn Unknown user config "always-auth". This will stop working in the next
major version of npm.
```

The key is deliberate. npm 11 authenticates from `_auth` alone and does not need
it, but yarn 1.x sends no `Authorization` header without it — so it is written
for yarn's benefit, and npm is correctly reporting that the key is not one of
its own. Verified against npm 11.12.1.

Note the deprecation, though: npm says it will stop *accepting* the key in its
next major version. That breaks the warning, not your authentication — npm never
used the key to begin with.

## Planned

Not implemented in this build; these exit non-zero today:

```
nxrm doctor        Explain why a deploy or download was blocked
nxrm audit         Check dependencies against policy before you commit
nxrm setup maven   Write ~/.m2/settings.xml
```

## Development

```bash
go test ./...           # all tests
go test -race ./...     # with the race detector
go vet ./...
gofmt -l .              # should print nothing
```

`testserver/` is a stand-in for Nexus that implements the CLI login protocol
only, so `nxrm login` can be exercised end to end without booting the Nexus
monolith:

```bash
go run ./testserver                       # listens on 127.0.0.1:8099
nxrm login --url http://localhost:8099
```

Pass `--addr` if something else already holds that port:

```bash
go run ./testserver --addr 127.0.0.1:9090
```

It is a test fixture: sessions live in memory, tokens are fake, and any password
is accepted. It binds to localhost and prints a warning on startup.

## Status

Early and unofficial — a personal project, not a supported Sonatype product.
`nxrm login` needs a Nexus build that exposes the CLI login endpoint; against a
Nexus without it, login reports that the server does not support CLI login.
