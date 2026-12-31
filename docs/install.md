# Installing the server

ptt-server is one Go program with no cgo, for Windows, macOS and Linux. There is no installer or release build yet:
build it from source and set up its folder with `ptt-server setup`.

```bash
go build -o ptt-server .            # ptt-server.exe on Windows
./ptt-server setup --dir ~/ptt-server --user hen --address myhome.example.org
cd ~/ptt-server && /path/to/ptt-server              # run it (Ctrl+C stops it and removes the router's mapping)
ptt-server enroll-code hen          # in another console, from the same folder: scan the QR code with the app
```

The program changes to its own folder when the current one has no `config.json` but its own folder has one
(`auth.UseInstallFolder`), so a copy kept in the server folder runs from anywhere.

## Setup

`ptt-server setup` makes or completes a server folder. It writes only inside `--dir`; files already there are kept,
so it can run again at any time and only adds what is missing.

```
ptt-server setup --dir <folder> [--user <name>] [--import-ca <folder>] [--address <name or IP>]... [--port <port>]
ptt-server setup --dir <folder> --move-from <old server folder>
```

| What | Made |
|---|---|
| `config.json` | the certificates' paths, `"enrolled_only": true`, `public_url` (from the first `--address`, else this PC's first private IPv4 address; none when it has none) and `port` when not the default 56400 |
| `users.json` | with the `--user` given; more with `ptt-server user add` once the server runs |
| `certs/ca.pem`, `certs/ca-key.pem` | this server's own CA (RSA 4096, CN `ptt-server-ca`, 10 years; package `certs`), or the one `--import-ca` names |
| `certs/server.pem`, `certs/server-key.pem` | the TLS certificate (RSA 2048, `serverAuth`, 825 days, the most iOS takes) for `localhost`, the host name, every private IPv4 address and each `--address` |

The server writes `admin.token` at every start, `ptt.db` (prekeys and the message queue, SQLite) and `pairs.json`
(pairs and blocks) as they are needed, and `devices.json` / `devices.revoked.json` once a device enrolls.

- **Each server has its own CA.** Phones enroll by the QR code, which pins the server's key, and keep its CA from
  `enrollDevice` / `serverInfo.caCertificate`. Keep `certs/ca-key.pem` private and backed up: a new CA means every
  device enrolls again.
- When `config.json` is there but its CA is missing, setup refuses rather than make another (that would lock every
  device out): put the files back, give `--import-ca`, or `--new-ca` to start again.
- A server certificate that doesn't list an `--address` (or a new LAN address) is kept with a note; phones enrolled by
  QR code check the key, not the names, so they still connect. `--reissue-server-cert` makes it again (the old files
  are kept as `.bak`), with a **new key**, which changes the server's id: phones must enroll again.
- `--move-from <old folder>` copies `config.json`, the certificates, `users.json`, `devices.json`,
  `devices.revoked.json`, `pairs.json`, `journals.json` and `ptt.db` from a server moved from another PC (stop it first); the old
  folder is only read, and `admin.token` isn't copied.

## A second server for testing

A test server beside the real one runs from its own folder (`ptt-server setup --dir <folder> --port 56410`) with its
own `admin_addr`, and with the router left to the real server:

```jsonc
  "port": "56410",
  "admin_addr": "127.0.0.1:8092",
  "port_mapping": false,   // the real server maps the router's port; a test server mustn't take it over
  "discovery": false       // optional: don't publish the test server in the DHT
```

## Email

With `gmail` in `config.json`, the server mails each user its enrollment link: `ptt-server enroll-code <email>` sends
the `ptt://enroll` link (with the server's address, fingerprint and DHT key, as the QR code has them) and the code
to the user's email, and prints only where it went (docs/authentication.md, "Enrollment by email"). The mail goes
through the **Gmail API** with a **send-only grant**: the server keeps no password, the grant can send mail and can't
read any, and it is revoked in the Google account at any time (2026-11-22, hen). Without `gmail`, `enroll-code`
prints the code and its QR code as before, and nothing is mailed.

Once, in Google Cloud (any project, for example the Firebase one):

1. **APIs & Services → Library**: enable the **Gmail API**.
2. **OAuth consent screen**: user type External, the app name (Talk), your address as the support and developer
   contact, the scope `.../auth/gmail.send`, and your Gmail address under **Test users**. Leave it in testing: only
   the test users can sign in. (In testing Google ends the grant after 7 days; publishing the app, with no
   verification needed for your own account, keeps it until revoked.)
3. **Credentials → Create credentials → OAuth client ID**, type **Desktop app**. Download the JSON into the server
   folder as `gmail-client.json`. It identifies the app, not your account, but keep it private.

Then in `config.json`:

```jsonc
"gmail": {
  "client_file": "gmail-client.json",
  "token_file": "gmail.token",   // optional (default): where mail-login keeps the grant, a secret
  "from_name": "Talk"            // optional: the name beside your address
}
```

and at the server's own desktop (the sign-in comes back to this computer's loopback address), in the server folder:

```
ptt-server mail-login            # opens the browser; --no-browser prints the address to open
```

Sign in with the Gmail account to send from and allow **Send email on your behalf**. It writes `gmail.token` (the
address and a refresh token, owner-only), and the server uses it after a restart: its log says `Mail: enrollment
links are mailed from ...`. Both files are gitignored. To stop it, remove ptt-server under **Google Account →
Security → Your connections to third-party apps**; `enroll-code` then fails and says to run `mail-login` again.

A server set up before 2026-11-22 may have `smtp` in `config.json`. It still starts; its log says the key is no
longer used. Remove it and delete `smtp.password`.

## Push (FCM)

Phones that aren't connected are woken through Firebase Cloud Messaging (docs/messaging.md, "Push"). The server
needs the Firebase project's **service-account key**: in the Firebase console, Project settings › Service accounts ›
Generate new private key. That downloads a JSON file named like `<project>-firebase-adminsdk-<id>.json`. Put it in
the server folder and name it in `config.json`:

```jsonc
  "fcm": {
    "service_account_file": "talk-3e556-firebase-adminsdk-fbsvc-0cbb81ebe6.json"
    // "project_id": "talk-3e556"   optional: default the file's project_id
  }
```

- **The key is a secret.** Anyone with it can send pushes to every phone of the app. Keep it only in the server
  folder (readable by SYSTEM and Administrators on Windows, as below), never in git: `.gitignore` leaves out
  `*-firebase-adminsdk-*.json`. `setup --move-from` doesn't copy it; copy it by hand. If it leaks, delete the key in
  the console (Google Cloud › IAM › Service accounts › the firebase-adminsdk account › Keys) and make a new one.
- The server signs in with the key itself (an RS256-signed JWT traded at Google's token endpoint for an hour's access
  token, standard library only) and sends to `https://fcm.googleapis.com/v1/projects/<project>/messages:send`. It
  needs outbound HTTPS to `oauth2.googleapis.com` and `fcm.googleapis.com`; nothing comes in.
- Without `fcm` the server runs with no push and says so at start ("Push: off"); phones then receive only while
  connected, and `serverInfo.push` is false. A key file that can't be read stops the server at start, so a typo
  doesn't turn push off unnoticed.
- `fcm.endpoint` (default `https://fcm.googleapis.com`) is for tests.

## LiveKit

The live talk path (phase 5b, docs/messaging.md "Live talk") runs a stock **livekit-server** beside ptt-server: one
node, no Redis, and its own relay (TURN) only as below. ptt-server signs the phones' room tokens after its own checks, passes LiveKit's signalling
through `/rtc` on its own port (so only enrolled devices reach it), takes cut-off devices out of rooms with LiveKit's
room API, and runs livekit-server itself, starting it again when it exits. Without `"livekit"` in config.json the
server runs as before and talk goes by the clip path only.

- **config.json**: `"livekit": {}` turns it on with the defaults; setup writes it for a new server. Fields:
  `binary` (default: `livekit-server.exe` / `livekit-server` beside ptt-server when it is there; `"none"` runs
  nothing), `config_file` (`livekit.yaml`), `keys_file` (`livekit.keys`), `url` (`http://127.0.0.1:7880`),
  `tcp_port` (7881), `udp_port` (7882), `relay` (true; below) and `turn_port` (7883), `keep_calls` (true: the server keeps a call's streams while someone in it
  records it, encrypted end to end; docs/messaging.md, "Saved calls"; each kept call takes disk, about 1 GB per hour of a 4-person
  video call), `keep_call_days` (7: days a kept call is held after its recording starts, then the hourly sweep
  deletes it), `max_call_devices` (32: the most devices in one call; it was 8 until
  2026-11-22). In a video call every device receives every other camera, so the server's upload grows with the
  square of the count: phones take a small simulcast layer for small tiles, but a full 32-device video call can
  still need well over 100 Mbit/s of upload from the server.
- **`ptt-server setup`** (run it again after adding `"livekit"`) makes `livekit.keys`, LiveKit's API key and secret
  as `key: secret` (a secret, gitignored, never in chat), and `livekit.yaml`: signalling on `127.0.0.1:7880`, media on
  TCP 7881 and UDP 7882, `use_external_ip: true` (LiveKit finds the public address by STUN). Files already there are kept.
  `livekit.yaml` holds no keys: ptt-server gives LiveKit the ones in `livekit.keys` in the `LIVEKIT_KEYS`
  environment variable when it starts it. (Not `key_file`: on Windows LiveKit refuses any key file, because Go
  reports every file there as readable by others. A `livekit.yaml` from before 2026-11-22 names `key_file:
  livekit.keys`; delete that line. If you start LiveKit yourself, set `LIVEKIT_KEYS` to the line in `livekit.keys`.)
- **The program**: `ptt-server setup` downloads LiveKit's latest release beside ptt-server when no livekit-server is
  there (checked as `livekit update` checks it; one already there is kept). LiveKit publishes Windows and Linux
  builds only, so on macOS setup says so: install it another way (it is Go and builds from source) and set `binary`.
  `ptt-server livekit update` does the same download by hand. Its log lines go into ptt-server's log, prefixed `LiveKit:`. ptt-server's own
  release downloads carry the LiveKit it was tested with.
- **Upgrading LiveKit**: `ptt-server livekit update [version]`, from the server folder (package `livekit`,
  `update.go`). It asks GitHub for LiveKit's latest release (or that version), downloads the archive for this OS and
  processor, checks it against the release's checksums file, checks that the program in it runs and reports the
  version it should, then puts it in place, keeping the old one as `livekit-server(.exe).old`. It then calls the
  running server's `restartLiveKit` (admin API), which stops LiveKit and starts the new one at once: live talk and
  calls drop for a few seconds, messages and push don't. If the server isn't running, it starts the new one when it
  starts. LiveKit is a separate program (not a library in ptt-server) so that it upgrades this way, without a new
  ptt-server, and so that a crash in it doesn't take messaging down; the two meet only at LiveKit's room API and its
  tokens. To go back, run it with the old version number.
- **The relay, for networks that block the media ports** (2026-12-16, hen): hotel, office and public Wi-Fi often
  let only the web's ports out, so UDP 7882 and TCP 7881 never connect and live talk and calls fail. ptt-server starts
  LiveKit with its relay (its TURN server) on, through LiveKit's own `LIVEKIT_TURN_*` variables (`livekit.RelayEnv`;
  no change to `livekit.yaml`): TURN over plain TCP on port 7883 (`turn_port`). LiveKit's relay listens on every address,
  but neither the router nor the firewall opens that port, and only ptt-server connects to it, on loopback. The
  phones reach it through ptt-server's own port: a connection that opens with a STUN message instead of TLS is
  passed to it (`relaylistener.go`), anything else that isn't TLS is closed, and at most 64 are passed at once.
  `/rtc` tells each phone the relay is at the address it reached the server at (docs/messaging.md, "Live talk"), so
  with the outside 443 address (docs/discovery.md) the whole app works on a network that lets only 443 out. A phone
  tries the direct paths first and uses the relay only when they fail, so on other networks nothing changes; through
  it, audio rides TCP, which stalls briefly when the network loses packets. The relay needs LiveKit's credentials,
  which only a phone in a room has, and passes media only to LiveKit's own ports on this machine; the media inside
  stays encrypted end to end. It is TURN over TCP, not TLS: a phone's WebRTC checks a TURN server's certificate
  against the public authorities, which this server's own CA isn't, so a network that inspects traffic on 443 and
  allows only real TLS still blocks it. `"relay": false` turns it off; with `"binary": "none"` (LiveKit started
  some other way) it is off, since ptt-server can't pass LiveKit the variables.
- **The router and firewall**: the server maps UDP 7882 and TCP 7881 with the same numbers outside (package
  `portmap`, `Exact`), since LiveKit tells the phones its own port numbers. On Windows, `ptt-server service install`
  (or `ptt-server service firewall`, the rules alone) adds the Windows Defender Firewall rule "Push-to-talk
  LiveKit" for livekit-server.exe on those two ports.

## The Windows service

On Windows, in an administrator's console in the server folder:

```bat
ptt-server service install     :: the PttServer service, started at boot, restarted if it stops on an error,
                               :: and firewall rules: the TCP port in config.json for ptt-server, and
                               :: with "livekit", TCP 7881 and UDP 7882 for livekit-server.exe
ptt-server service firewall    :: only those firewall rules (for a server started some other way)
ptt-server service start | stop | uninstall    :: uninstall removes the rules too
```

The service runs from the program's folder and writes its log to `server.log` there (at most 20 MB, then
`server.log.old`). Keep the server folder readable only by SYSTEM and Administrators, since it holds `certs/ca-key.pem`,
`admin.token` and the FCM service-account key:

```bat
icacls C:\PttServer /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F /grant:r *S-1-5-32-544:(OI)(CI)F
icacls C:\PttServer\* /reset /T /C
```

On macOS and Linux run it with launchd or systemd from the server folder.

## Deploying from the release branch

The owner's server updates itself from the `release` branch (hen, 2026-12-04): merge main into `release` and
`.github/workflows/deploy.yml` runs on a GitHub Actions runner on the server PC. It vets, tests and builds the pushed
commit there, then `deploy/deploy-windows.ps1` keeps the old program as `ptt-server.exe.bak-before-<commit>`, stops
ptt-server and livekit-server, puts the new one in place, starts it with the folder's `start-ptt.ps1` and, if it isn't
running ten seconds later, puts the old one back and fails the run. Actions › Deploy › Run workflow (on `release`)
deploys again by hand. The repository and its Actions logs are public, so the script prints versions and process
state, never the server log. The job first marks its work folder as a safe git directory: the runner may run as
another Windows user than the one who made the folder (after a reboot it starts from the "PTT autostart" task), and git
refuses such a checkout as "dubious ownership" (2026-12-07).

Setting up the runner, once, at the PC in an administrator's PowerShell (the steps and the one-time code are on
GitHub: Settings › Actions › Runners › New self-hosted runner › Windows):

```powershell
mkdir C:\actions-runner; cd C:\actions-runner
# download and unpack the runner as GitHub's page shows, then:
.\config.cmd --url https://github.com/chencohensolutions/push-to-talk-server-go --token <the code from that page> `
  --name hen-server --labels ptt-production --runasservice --windowslogonaccount "NT AUTHORITY\SYSTEM"
```

It runs as a service as SYSTEM, so it can stop the ptt-server an administrator started and start the new one (which
then runs as SYSTEM too); Go and git must be on the system PATH.
Because the repository is public, keep Settings › Actions › General › "Require approval for
all external contributors" on (a stranger's pull request could otherwise ask for this runner), and protect `release`
so only the owner pushes to it.

## Ports

| Port | Who listens | Open to the internet |
|---|---|---|
| TCP 56400 (`port`) | ptt-server: GraphQL on `/query`, the WebSocket on `/ws`, `/blob`, LiveKit's signalling passed through on `/rtc`, and LiveKit's relay (TURN over TCP) passed through | Yes: the server maps it on the router itself (docs/discovery.md), or forward it by hand |
| TCP 443 outside (`port_443`) | the router forwards it to `port` above: the same server, for networks that let only the web's ports out | Yes: the server maps it, unless another machine at home holds 443 or the router maps nothing below 1024 (ASUS); then forward outside 443 to `port` by hand and set `"port_443_by_hand": true` |
| TCP 127.0.0.1:8082 (`admin_addr`) | the admin API | No, loopback only |
| outbound HTTPS | ptt-server to `oauth2.googleapis.com` and `fcm.googleapis.com`, with `fcm` set | Outbound only |
| TCP 127.0.0.1:7880 (`livekit.url`) | LiveKit's signalling and room API | No, loopback only: phones reach it through `/rtc` |
| UDP 7882, TCP 7881 | LiveKit's media | Yes, same number outside and inside (the server maps them with its own port) |
| TCP 7883 (`livekit.turn_port`) | LiveKit's relay; ptt-server passes phones to it | No: phones reach it through `port` |

56400 is next to Journal's 56398, so both servers can run on one PC.

Bots scan open ports, 443 all day. So the log names a connection from an internet address, and a failed TLS
handshake from one, at most once in ten minutes for each address (`middleware.go`, `quietLog`); addresses at home
are always named.

## Versions

`version/VERSION` is the release's semantic version, `1.0.0` (MAJOR.MINOR.PATCH; the date versions `2026.11.21`
came before 1.0.0). `ptt-server version` prints it with the build's commit from the Go build info. Releases are the
GitHub releases `v1.0.0` and on, with ptt-server built for each platform (`CGO_ENABLED=0 go build -trimpath`) and
their SHA-256 sums.

## App updates

The server tells the phones when a new release of the Talk app is out, so no phone asks GitHub on a timer (2026-11-22,
hen). Package `apprelease` reads `https://api.github.com/repos/<app_releases>/releases/latest` when the server starts
and every hour after (one request for the whole server). GitHub's "latest" leaves out pre-releases, so the dev builds
published as pre-releases are never offered. A release counts once it has its `talk-<version>.apk` and a
`SHA256SUMS` line for it; until then it is tried again the next hour.

The latest release seen is kept in `app-release.json` (`app_release_file`), so a restart doesn't announce it again.
When the hourly read finds a release it hadn't seen, the server sends every device with an FCM token the push
`app_update` (normal priority, kept a week; docs/messaging.md, "Push"). The first release a new server ever sees is
kept without a push: a phone that needs it finds it when the app opens.

`appRelease` (certificate required) answers the release: its tag, version, the APK's address on GitHub, size and
SHA-256, and its notes; null before the first read or with the watch off. A phone reads it when the app opens and
when `app_update` arrives. It downloads the APK from GitHub and installs it only when the file's SHA-256 matches and
it is signed with the phone's own app key. Android asks the user to confirm the install.

**Test builds** (2026-12-12, hen: "can it happen instantly without periodic check"). Phones running a debug build of
the app update themselves from its rolling `debug-latest` prerelease, main's newest build. So that they do it within
minutes of a merge, the server reads `releases/tags/debug-latest` every two minutes too (`apprelease.TestBuilds`,
with the last answer's ETag: GitHub doesn't count "not modified" against its 60 requests an hour), and when the APK on
it changes it pushes `app_update` (kept a day) only to the phones that registered as test builds (`registerPush`'s
`testBuild`, `test_build` in `devices.json`; 2026-12-12, hen: "update only my phone"). They read debug-latest and
install it; other phones aren't pushed. The first build seen after a start
isn't pushed (test builds also look each hour and when the app opens). It follows `app_releases`: `"none"` turns it
off too.

At once, too: right after the app's CI publishes debug-latest it sends this repository a `test-build`
repository_dispatch (the app repository's `SERVER_DISPATCH_TOKEN` secret: a fine-grained token for this repository
with Contents read and write). `.github/workflows/test-build.yml` runs on the server PC's self-hosted runner, like
deploys, and runs `ptt-server app-update --test-build` (the admin `pushTestBuild`) in `C:\src\ptt-server`, so the
test-build phones are pushed seconds after the
build is out; nothing on the PC is opened to the internet. Without the secret, or with the runner down, the two-minute
look still finds it.

**By hand.** `ptt-server app-update` (run in the server folder, like the other admin commands) has the running server
read the release now instead of at the next hour, and push `app_update` if it is new. `ptt-server app-update --push`
pushes the latest release to every phone even when it was announced before: for phones that missed the push, or after
a release's APK was replaced. Both print the release and how many devices were pushed. Restarting the server also
reads the release at once, and pushes a new one, but it drops every connection and call for a few seconds and never
pushes a release again.

| config.json | Default | |
|---|---|---|
| `app_releases` | `chencohensolutions/push-to-talk-kmp` | The GitHub repository (owner/name) the app is released from; `"none"` turns the watch off (no `app_update`, `appRelease` null). |
| `app_release_file` | `app-release.json` | The latest release seen. |

## Road data

The server keeps the roads the phones plan their ways to a meeting point with, some hundreds of megabytes in `roads/`,
fetched from this repository's releases by itself ([roads.md](roads.md); `road_data` in config.json, `"none"` for off).

## What is not here from Journal

journal-server-go has much this server intentionally leaves out: media storage, uploads and previews, search, faces,
OCR, the indexes and ONNX Runtime, libvips and libjxl, copies, peers and swaps, bundle downloads, the Windows
installer and self-update. ptt-server is a delivery service for ciphertext (see the plan), so none of them
applies; self-update may come back later in its own phase (releases are back: see Versions).
