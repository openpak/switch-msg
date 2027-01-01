# Switch Messaging (`switch-msg`)

OpenPak's Nintendo Switch background messaging sysmodule, Tesla/Ultrahand companion overlay, and shared `opmsg` IPC protocol headers.

| | |
| --- | --- |
| Console | Nintendo Switch |
| Sysmodule | `openpak-msgd` (boot2, title `01FE000000000F01`, Atmosphere) |
| Overlay | `openpak-msg.ovl` (Tesla / Ultrahand, no TLS/SSL) |
| Licence | AGPL-3.0-only, see [LICENSE](LICENSE) |

## What it does

- **`openpak-msgd` (`msgd/`):**
  - Long-polls `/_openpak/chat/events?after_id=<id>&timeout=20s` over `libnx` `ssl` + `bsd:u` (seeds `latest_id` with `timeout=0` on startup so old messages never fire stale toasts).
  - Emits native `overlayDisp` top-left notifications via `ovln:snd` (source `"overlay"`, tag `10001`, `0x50` bytes: NUL-terminated UTF-8 username in `0x00..0x3F`, little-endian `u64` `nsa_id` in `0x48..0x4F`, with an incrementing fallback counter when `nsa_id` is `0`). Ordinary chat toasts can include a short preview. HOME alerts request an eligible sender name, preview and avatar ID. The poller checks the selected profile and session before caching events and again after acquiring the notification sender for each toast, including within a batch. A player change or sign-out at that point drops pending previews without rewinding the event cursor.
  - Serves the `"opmsg"` CMIF IPC service (up to 4 concurrent sessions) backed by an in-memory cache of up to 10 conversations and 16 messages per thread.
  - Authenticates automatically via `acc:u1` (`AccountServiceType_System`): enumerates local profiles, checks BAAS link status, fetches the selected profile's `id_token`, and exchanges it at `POST /_openpak/chat/device-token` for a scoped `chat:dm` RS256 bearer token (refreshed every 12 hours or on HTTP `401`). During play the single open player takes priority over an IPC pin. Outside gameplay auto mode picks the sole linked profile or follows `accountGetLastOpenedUser()` when multiple linked profiles exist; clients may pin a specific profile via IPC.
  - Supports an optional `msg_token.json` override (a non-empty `token` overrides `acc:u1` login; an empty/omitted `token` still allows overriding `base_url` for staging servers). Raw tokens are never logged.
- **`openpak-msg.ovl` (`overlay/`):**
  - Lightweight 4-screen `libtesla` overlay consuming `opmsg` IPC only (zero TLS/SSL or sockets):
    1. **Inbox:** active profile & status/unread header (fails soft when `openpak-msgd` is not running or not signed in), up to 10 recent DMs, `Profile` row, `X` refresh, `Y` switch profile, `A` open, `B` exit.
    2. **Thread:** last 16 messages, customizable quick-reply presets, and **Type reply...**.
    3. **Keyboard:** compact D-pad/stick and touch QWERTY keyboard (max 160 chars; `A` key, `B` backspace/cancel, `Y` space, `X` shift, `+` send, `L` cancel).
    4. **Switch Profile:** choose **Auto (follow active user)** or pin any linked local profile.
- **Shared IPC headers (`include/`):**
  - [`include/opmsg.h`](include/opmsg.h) — shared C/C++ command IDs, error codes, and fixed-size structs.
  - [`include/opmsg_client.h`](include/opmsg_client.h) — inline `libnx` `serviceDispatch*` client helpers shared by `openpak-msg.ovl` and the native Community applet.

## SD Card Paths

- `/atmosphere/contents/01FE000000000F01/exefs.nsp` — `openpak-msgd.nsp` (plus empty `flags/boot2.flag` when enabled).
- `/switch/.overlays/openpak-msg.ovl` — companion overlay for Tesla / Ultrahand.
- `/atmosphere/config/openpak/msg_token.json` — optional override `{"base_url": "https://lp1.nso.nintendo.net", "token": "<scoped-dm-jwt>"}`. Omit `token` (or set it to `""`) to keep automatic `acc:u1` login while pointing `base_url` at a custom/staging server; `base_url` defaults to `https://lp1.nso.nintendo.net` if omitted. Never log or share this file.
- `/atmosphere/config/openpak/quick_replies.txt` — optional quick-reply presets, one per line (max 12; blank lines and `#` comments ignored). Defaults: `In a match`, `One sec!`, `On my way!`, `Join my lobby`, `Can't right now`, `GG!`.

## Build

Requires devkitPro (`devkitA64` and `libnx`):

```sh
export DEVKITPRO=/opt/devkitpro
make msgd       # produces msgd/openpak-msgd.nsp
make overlay    # produces overlay/openpak-msg.ovl
make test       # host-side ASan/UBSan tests (no devkitPro required)
```

Or with the official container image:

```sh
podman run --rm -v "$PWD":/src:Z -w /src docker.io/devkitpro/devkita64 make all
```

### Vendored dependency

`overlay/libs/libtesla` contains the header-only [`WerWolv/libtesla`](https://github.com/WerWolv/libtesla) pinned at commit `f766e9b607a05e9756843cbd62b3bfb98be1646c` (GPL-2.0, licence preserved in `overlay/libs/libtesla/LICENSE`).

## Docs

- [Native Community Applet Contract](docs/native-applet-contract.md)

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE).

### Optional Discord notifications (development)

The Switch Discord module can request a generic native alert using a payload-free `opmsg` command 8. The caller supplies no sender, preview, account identifier or credentials. Any local client with service access can request this fixed notice. The IPC handler coalesces requests within three seconds. Native notifications share a serialized sender with OpenPak chat. Discord alerts do not enter the OpenPak conversation cache and do not require the OpenPak overlay.

Build with a libnx revision including `switch/services/ovln.h` (tested with 846b36ed45ee65afaafc683edc77cb115b58c689). Hardware notification delivery and Game Cards launching remain unverified.

## Experimental Community DM alerts

The device-token poll accepts an optional top-level `community_dm` string
on successful events responses, including idle responses. The format is
`<grant>:<sequence>:<notify>`. The grant is a random 32-character lowercase
hex identifier scoped to the linked account, console and permission epoch.
Rotate it on relinking, revocation or renewed consent. It conveys no authority.
The sequence is a monotonically increasing unsigned counter encoded as 16
lowercase hex digits. Use `1` for a new eligible unread DM and `0` for
a silent advance. Keep sender and preview data out of this cursor.

The server must check the current player link or standalone grant at response time,
suppress muted, blocked and read messages, and omit the field on denial or
lookup failure. The first snapshot of each grant seeds silently. Later
advances coalesce to at most one OpenPak Chat alert per poll.
Missing or invalid snapshots, auth loss and failed polls clear the in-memory
cursor. Manual token overrides cannot enable alerts. The existing message
cache, IPC and applet profile remain independent.

### HOME Chat preview

With no active standalone registration, the default device poll creates
a per-player installation key in
`sdmc:/config/openpak-community.session.<uid-hash>.home`. The poller creates
the config directory if missing. The file is created exclusively from kernel entropy,
a timestamp counter and a hash of the player. A malformed existing key or
storage error leaves HOME registration unavailable. Keep FTPd closed and
protect this unencrypted file. No browser credential or message is stored.
The poller prefixes this key with `home-` in the same private header, only
while exactly one matching player is playing. Registration alone does not
authorize alerts.

The poller queries acc:u1 command 120 on a separate short-lived session.
On firmware 23.6.0 the session closed with `0xf601` while command 3 succeeded.
Only that query error enables a fallback to ListOpenUsers, and once observed
on a connected session the poller latches the fallback so it does not keep
re-opening and force-closing `acc:u1` sessions on every poll. While an
application is running (`pm:dmnt` nonzero PID), the fallback requires the same
nonzero PID before and after the query: a single open player overrides any idle
or pinned profile, multiple open players suppress delivery, and an empty open
user list (for example homebrew or a title screen that has not opened an `acc`
session) falls back to `accountGetLastOpenedUser()` just like the HOME menu.
When `accountGetLastOpenedUser()` returns a valid unlinked local profile, the
poller does not fall back to another linked profile; it only falls back to the
first linked profile when no last-opened user is recorded yet. An in-flight
poll is cancelled immediately if the active or last-opened player changes. A
failed session, multiple open users, unlinked active player or player change
suppresses delivery.
ListOpenUsers can include applets, so test with other apps closed. A
single open user is weaker evidence than a game-specific user list.
The fallback suppresses ordinary sender and text previews and allows
only verified Community DMs when one user is open. An applet can also
open a user, so keep other apps closed. The HOME poll requests
X-OpenPak-Chat-Preview: 1. Parse community_preview only after the player,
installation and session checks. The native notification uses the sender
name and a short second line, with from_nsa_id for the firmware avatar
lookup. On a missing picture the firmware can show a silhouette.
Anyone watching can see the text. No preview enters the IPC cache.
A failure listing profiles on the main session still clears the cached
profiles and reconnects on the next scheduled check.

Inspect `sdmc:/atmosphere/openpak-msgd.log` for `alert registration`
transitions. The service distinguishes unavailable player lookup, multiple
players, missing links, standalone priority, storage errors, unreadable keys
and entropy failure. Repeated states are suppressed. A HOME key ready entry
means local preparation succeeded. It does not confirm delivery to the server
or a successful first poll. Leave any damaged file in place for recovery and never
share session or installation files. Earlier logs can contain nicknames.

Gameplay notifications only display the sender and preview. The service
does not request controller access or flash the HOME light. Pressing HOME
returns to the menu. Update the branding payload to remove the HOME symbol
from the notification artwork independently of the service.

Start an online game as one linked player. The first successful poll seeds
silently. A new unread friend DM should alert automatically, without
opening Chat. Save and close the game before opening HOME Chat to read it.
Opening Chat with a suspended game has frozen HOME during testing.
Back up exefs.nsp before replacing a boot module.

### Poll connection cleanup

The poller uses raw BSD descriptors. As required by the libnx
`sslConnectionSetSocketDescriptor` contract, it closes the returned
descriptor before `sslConnectionClose`, then releases any distinct original
socket and the context. `make test` exercises the shared HTTPS exit path
with separate, identical and absent descriptors, partial setup and request
buffer clearing. This host test does not run firmware services or establish
the cause of the suspended-game freeze.

### Standalone applet

After applet opt-in, the poller reads exactly 64 lowercase hex characters
from `sdmc:/config/openpak-community.session.<uid-hash>.alerts` for the
selected player. The service checks the active player again after polling
and suppresses alerts when the player changed or several are active.
This is a separate
unencrypted installation secret. Keep FTPd closed and protect the SD card.
The poller checks the encrypted profile file exists without opening it.
Only a device-token GET to the default events route carries the
`X-OpenPak-Community-Installation` header. The poller rechecks the key
after the response and again after acquiring the notification sender and
checking the current player. It discards the signal on removal or rotation,
clears the cursor and seeds the next eligible snapshot silently. A notification
already submitted to the system cannot be recalled.

Run `make test` to exercise the production polling code with synthetic player
and transport responses, temporary registration files and a test sender.
The harness checks silent initialization, repeat suppression, generic alerts,
inactive and multiple players, manual overrides, sign-out and late revocation.
It also feeds a simulated command 120 disconnect through the production
fallback, profile selection and polling code. It verifies a silent baseline,
one notification with a name, preview and avatar ID and suppression if a different player takes over
during the request or while the notification sender opens.
Manual token and alternate host configurations skip this registration.

The server adapter and Fluxer alert provider must both be enabled.
Gameplay delivery remains unverified. Never install a boot module as
part of an applet-only update.
