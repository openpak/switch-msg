# Native Community Applet Contract

Handoff specification for building a native Nintendo Switch applet (`.nro` / `.nsp`) to replace the default `systemWeb` inbox launched from the **OpenPak Community** HOME Menu button.

## 1. Launch Hook & Sharing Constraint (`AppletId::Lhub`)

On Horizon OS 23.x, the Community / NSO library applet (`AppletId::Lhub`, `0x35`) shares title ID `0100000000001042` (`systemWeb`) with:

- eShop (`0x14`)
- LoginShare (`0x18`)
- Login (`0x36`)
- Share (`0x37`)

**Do not** override `/atmosphere/contents/0100000000001042/exefs.nsp` directly; doing so hijacks eShop, Login, and Share.

Instead, the boot package (`ams_mitm` / `switch-patcher`) uses a targeted `am` / `appletAE` redirect matching **only** `AppletId::Lhub == 0x35`, routing it to an unused registered stub title ID (or `hbl` slot) when the native binary is present on SD.

### Automatic `systemWeb` Fallback

When the native applet binary is absent from the SD card (or disabled), the redirect does not trigger and `AppletId::Lhub` opens the default `systemWeb` Community page at `https://<env>.nso.nintendo.net/` with full DM support. Your applet does not need to implement the fallback path itself, and users can add or remove the binary at any time without breaking the button.

## 2. Memory Pool & Applet Lifecycle

Because the user can open Community while a game is suspended in the background:

- **Memory pool:** Stay strictly within the **Applet memory pool** (`AppletType_LibraryApplet`). Do not assume Application pool RAM. Keep heap usage minimal and avoid holding large decoded image caches.
- **Launch data (`IStorage`):** Read launch input storage via `appletPopInData` using `libnx` (`appletStorageGetSize`, `appletStorageRead`, `appletStorageClose`). Tolerate missing or unexpected arguments and exit cleanly if an unsupported launch request arrives.
- **Main loop & exit:** Run inside `appletMainLoop()`. Honor `AppletMessage_ExitRequest` and HOME button exit requests promptly, release all open services (including `opmsg`), push an empty/result `IStorage` via `appletPushOutData` if required by the caller, and return normally from `main`.
- **Text input:** Use HOS's native software keyboard (`swkbdCreate`, `swkbdConfigMakePresetDefault`, `swkbdShow`, `swkbdClose`) for composing DMs. Set `swkbdConfigSetStringLenMax` to `500` UTF-8 characters (matching the backend limit).

## 3. Messaging Data Access

The native applet may talk to `openpak-msgd` over local IPC (recommended when the sysmodule is running) or call the `nx-baas` HTTPS endpoints directly (required if the user has not enabled `openpak-msgd`).

### Option A: `opmsg` CMIF IPC (via `openpak-msgd`)

Include the shared headers directly from this repository:

- [`include/opmsg.h`](../include/opmsg.h) — service name, limits, command IDs, error codes, and fixed-size packed-safe structs.
- [`include/opmsg_client.h`](../include/opmsg_client.h) — inline `libnx` `serviceDispatch*` wrappers usable from C and C++.

Summary:

- **Service name:** `"opmsg"` (non-domain CMIF, max `4` concurrent sessions; `openpak-msgd` title ID `01FE000000000F01`).
- **Fail-soft:** `opmsgConnect()` returns an error when `openpak-msgd` is not installed or enabled. Handle that gracefully (either fall back to Option B or display a status note).
- **Commands:**

| ID | Name | In | Out / Buffer |
| --- | --- | --- | --- |
| `0` | `GetStatus` | — | `out OpmsgStatus` (128 B) |
| `1` | `ListConversations` | — | `out u32 count`, `HipcMapAlias Out OpmsgConversation[10]` (280 B each) |
| `2` | `ListMessages` | `in char peer_id[64]` | `out u32 count`, `HipcMapAlias Out OpmsgMessage[16]` (368 B each) |
| `3` | `SendMessage` | `in char peer_id[64]`, `HipcMapAlias In char body[512]` | `out u32 result_code` (`OpmsgError`) |
| `4` | `MarkRead` | `in char peer_id[64]` | — |
| `5` | `RefreshNow` | — | Wakes the background poller immediately |
| `6` | `ListProfiles` | — | `out u32 count`, `HipcMapAlias Out OpmsgProfile[8]` (72 B each) |
| `7` | `SelectProfile` | `in uint64_t uid[2]` | Pins a profile, or `{0, 0}` for Auto (follow `accountGetLastOpenedUser()`); wakes poller |

Notes:

- All strings are NUL-terminated UTF-8.
- `ListMessages` returns up to 16 cached messages (oldest first). If the peer's thread is not yet cached, `openpak-msgd` returns `0` immediately and schedules an async fetch; poll again after ~500 ms–1 s.
- `SendMessage` queues the HTTPS `POST` asynchronously and returns an `OpmsgError` code immediately (`OPMSG_OK` = `0`).
- `OpmsgStatus` includes `active_nickname[40]`, `profile_count`, and `pinned` (`0` = Auto, `1` = pinned). By default `openpak-msgd` signs in automatically over `acc:u1` (exchanging the selected profile's BAAS `id_token` via `POST /_openpak/chat/device-token` and refreshing every 12 hours or on HTTP `401`). Switching profiles clears cached conversations, messages, and seen event IDs before re-seeding with `timeout=0`.

### Option B: Direct HTTPS (`/_openpak/chat/*`)

Use `https://<env>.nso.nintendo.net` (default `https://lp1.nso.nintendo.net`) with `Authorization: Bearer <token>` (scoped RS256 DM-only JWT, ~1 KiB; never log it). When using `openpak-msgd`, `/atmosphere/config/openpak/msg_token.json` is optional: a non-empty `token` overrides automatic `acc:u1` login, while an empty/omitted `token` lets you override `base_url` alone (e.g. for staging servers):

```json
{
  "base_url": "https://lp1.nso.nintendo.net",
  "token": "<scoped-dm-jwt>"
}
```

Endpoints:

- `POST /_openpak/chat/device-token` — accepts `Authorization: Bearer <baas-id-token>` and returns a 24h scoped RS256 `chat:dm` JWT: `{"token":"...","token_type":"Bearer","scope":"chat:dm","expires_at":"...","expires_in":86400}`.
- `GET /_openpak/chat/conversations` — top-level JSON array:
  ```json
  [{"peer_id":"...","username":"...","nsa_id":42,"avatar_url":"...","unread":true,"last_message":"...","last_message_id":"...","last_sent_at":"..."}]
  ```
- `GET /_openpak/chat/conversations/{peer_id}/messages?before=<id>&limit=30` — top-level JSON array, oldest first:
  ```json
  [{"id":"...","from_account":"...","to_account":"...","body":"...","sent_at":"...","mine":true}]
  ```
- `POST /_openpak/chat/conversations/{peer_id}/messages` — body `{"body":"..."}` (max 500 UTF-8 chars), optional `Idempotency-Key` header, returns the created message object (`200` / `201`).
- `GET /_openpak/chat/events?after_id=<id>&timeout=20s` — long-poll (use `timeout=0` on startup to seed `latest_id` without firing stale alerts):
  ```json
  {"latest_id":"...","events":[{"message_id":"...","from_account":"...","from_username":"...","from_nsa_id":42,"sent_at":"..."}]}
  ```

## 4. Top-Left Notifications

`openpak-msgd` owns native `ovln:snd` notifications (source `"overlay"`, tag `10001`, `0x50` bytes: UTF-8 `from_username` in bytes `0x00..0x3F`, little-endian `u64` `nsa_id` in bytes `0x48..0x4F`). Verified HOME friend DMs use the text slot for the sender and a short preview, and the sender ID for firmware avatar lookup. Standalone Community alerts remain generic. The native applet does not need to emit `ovln:snd` messages itself; call `opmsgMarkRead()` when opening a thread to clear the local unread state.
