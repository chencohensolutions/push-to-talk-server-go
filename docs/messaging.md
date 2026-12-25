# Keys, pairing and messages

From phase 2 the server is a delivery service for libsignal ciphertext. The phones make every key; the server keeps
the **public** identity keys and prekeys, checks who may reach whom, and queues envelopes it can't open until each
device takes them. It never sees plaintext or a private key. The plan's "End-to-end encryption" section explains
the design; this page is what the server does.

```
Phone of dana                         ptt-server                              Phones of hen
─────────────                         ──────────                              ─────────────
                                                          ◀─────  uploadPrekeys (each device)
                                                          ◀─────  pairingToken → QR code with hen, identity key,
                                                                  token, a secret
scans the QR code
prekeyBundles(hen, routingToken) ───▶  one bundle per device of hen
checks the signatures against the
identity key from the QR code
/ws Send, one envelope per device,
  each with routing_token       ───▶  token is hen's, unused: route it ─────▶ /ws Envelope (pair request)
                                                                  checks the secret
confirmPair(hen)               ───▶  WAITING          ◀─────  confirmPair(dana)
                               ◀───  PAIRED envelope  ─────▶  PAIRED envelope, pair in pairs.json
/ws Send ⇄ Envelope, Ack       ◀──▶  queue (ptt.db)   ◀──▶    /ws Send ⇄ Envelope, Ack
```

## Keys

Every key is libsignal's serialized form, base64 in GraphQL. The server checks sizes, not signatures: verifying an
XEdDSA signature over a prekey needs libsignal, and the phones check them against the identity key they got from the
QR code anyway (`relay/keys.go`).

| Key | Kept in | Size |
|---|---|---|
| The user's identity key | `users.json` (`identity_key`, `identity_key_set_at`) | 33 bytes, `0x05` and 32 |
| Per device: registration id | `ptt.db`, `device_keys` | 1 to 16380 |
| Per device: signed EC prekey (id, public, signature) | `ptt.db`, `device_keys` | 33 + 64 bytes |
| Per device: last-resort Kyber prekey (id, public, signature) | `ptt.db`, `device_keys` | 1569 + 64 bytes |
| Per device: one-time EC prekeys (id, public) | `ptt.db`, `one_time_prekeys` | 33 bytes |
| Per device: one-time Kyber prekeys (id, public, signature) | `ptt.db`, `one_time_prekeys` | 1569 + 64 bytes |

Key ids are 0 to 16777215. The plan put the prekeys in `devices.json`; they are in SQLite instead, because a fetch
uses one up and the server would otherwise rewrite the whole registry on every fetch.

- **`uploadPrekeys(input)`**: `identityKey` must be the user's. The first device that uploads sets it; another one is
  refused `IDENTITY_KEY_MISMATCH`, so a second phone must be linked (below) to get it. A device's first upload needs
  `signedPrekey` and `kyberLastResortPrekey` (`MISSING_KEYS`); later uploads may leave them out and only add
  one-time prekeys, at most 100 of each kind per call and 500 held. An id the server holds is replaced. Answers
  `prekeyCount`.
- **`prekeyCount`**: `{ oneTimePrekeys oneTimeKyberPrekeys refillBelow }`; a phone uploads more when either is
  under `refillBelow` (20). Phones also replace the signed prekey weekly with an upload that carries it.
- **`prekeyBundles(user, routingToken)`**: `{ user identityKey devices { deviceNumber registrationId signedPrekey
  prekey kyberPrekey { … lastResort } } }`, one bundle per **active device** of the user: enrolled, not revoked, not
  expired, and with keys uploaded. The caller's own device is left out. Each fetch uses up one one-time EC prekey
  (`prekey` is null when none is left) and one one-time Kyber prekey (the last-resort one, `lastResort: true`, when
  none is left), lowest id first. Allowed for the caller's own user (its other devices), a contact neither blocked,
  or with a pairing token of `user` (5 fetches per token); `NOT_PAIRED`, `BLOCKED` or `UNKNOWN_USER` otherwise.
- **`replaceIdentityKey(identityKey)`**: after every phone of a user was lost (or reinstalled) and enrolled again.
  It revokes the user's other devices that still have keys, as `revokeMyDevice` does: they hold keys under the old
  identity key. (Until 2026-12-04 it was refused `OTHER_DEVICES_ACTIVE` until an admin revoked them, which left a
  reinstalled phone stuck: uninstalling tells the server nothing. Any device of the user may already revoke the
  others, so this gives nothing new away.) It drops the
  keys stored for the user's devices (they were signed by the old key) and sends each contact's devices an
  `IDENTITY_KEY_CHANGED` envelope whose `ciphertext` is the raw bytes of the new 33-byte key (not encrypted: it is
  public); their apps show "security key changed".
- `me.identityKey` is the user's identity key, null before the first upload.

## Pairing and contacts

Who may reach whom is in `pairs.json` (`pairs_file`; package `contacts`, written through a temp file and a rename):

```json
{
  "pairs":   [{ "users": ["dana", "hen"], "since": "2026-11-21T10:00:00Z" }],
  "pending": [{ "users": ["eve", "hen"], "introduced_at": "…", "confirmed": ["eve"] }],
  "blocks":  [{ "user": "dana", "blocked": "eve", "at": "…" }]
}
```

- **`pairingToken`** → `{ token expiresAt }`: 128 random bits (22 characters, base64url) for the caller's user, valid
  10 minutes, single use, kept in memory as a hash. At most 10 unused at once (`RATE_LIMITED`). The phone puts it in
  the Add contact QR code beside the user name, the identity key and a secret that never reaches the server. The
  code's format, `ptt://pair?v=1&u&k&t&s&f`, is the app's and is defined in push-to-talk-kmp's `docs/design.md`;
  the server only ever sees the token.
- **The pair request**: the scanning phone fetches `prekeyBundles(user, routingToken)` and sends one Send whose
  envelopes for that user all carry `routing_token`. The server routes it although the two aren't paired, uses the
  token up, takes it out of the envelopes, and records a pairing waiting in `pending`.
- **`confirmPair(user)`** → `WAITING` or `PAIRED`: each side confirms once its phone checked the other (the secret,
  the names). It needs a pairing waiting between the two from the last 7 days (`NO_PAIRING` otherwise, so nobody pairs
  without a token: a QR code, an invite or a request by email). When both confirmed, the pair is recorded and every device of both gets a `PAIRED` envelope
  naming the other in `sender_user`.
- **By email** (2026-12-06, hen: one door to add someone): **`userByEmail(email)`** → `{ user displayName paired }`
  or null (nobody has it, or it is the caller's own), any case, at most 30 lookups a minute per user
  (`RATE_LIMITED`). **`requestPair(user)`** → `{ token expiresAt }`: a pairing token of `user` made for the caller,
  used exactly as one from their QR code (bundles, the pair request, `confirmPair`), but only by the caller's
  pair request; counted against the caller (10 waiting at once, `RATE_LIMITED`), so requests never hold back the
  user's own codes; `UNKNOWN_USER` for nobody or oneself, `BLOCKED` either way. The request carries no secret of the
  user's phone, so their phone asks them (Add or Ignore) before it confirms.
- **`unpair(user)`**: removes the pair and any pairing waiting; a new QR code is needed to pair again.
- **`block(user)` / `unblock(user)`**: a block refuses everything between the two, both ways: Sends (`BLOCKED`), prekey
  bundles, pair requests with a token, `confirmPair`. The pair itself is kept, so `unblock` brings it back.
- **`contacts`** → `[{ user identityKey since blocked devices { deviceNumber registrationId } }]`: the paired users,
  with their active devices. **`blocked`** is the users the caller blocked. **`devices`** → `[{ deviceNumber name
  registrationId registeredAt current }]` is the caller's own user's enrolled devices (`registrationId` null until a
  device uploaded keys).

Members of one group may also send each other one-to-one envelopes, so they can hand out the group's sender keys,
but one-to-one calls and talk stay for contacts (see Talk and Calls).

## Groups

Phase 4 (2026-11-22). Who is in which group is in `groups.json` (`groups_file`; package `groups`, written through a
temp file and a rename):

```json
{ "groups": [{ "id": "3f2a…(32 hex)", "owner": "hen", "members": ["hen", "dana"], "invited": ["noa"],
               "created_at": "…" }] }
```

The server uses it **only to route**. The group's name and picture, and who its members are as far as the phones are
concerned (each with their identity key), go end to end in the owner's group changes, signed by the owner's devices.
A phone gives its sender key only to members the owner's devices named, so a member added by editing `groups.json`
alone gets copies of group messages it can't open: no reader is added that way (the app's tests check that side).

- `groups` lists the caller's groups (member or invited). `createGroup` makes one with the caller as owner and only
  member (at most 200 owned). `inviteToGroup(group, user)`: the owner only (`NOT_OWNER`), anyone on the server
  (`UNKNOWN_USER`, `BLOCKED`; only contacts until 2026-12-06, when hen asked that groups take anyone); at most 50 members and invited (`GROUP_FULL`). `acceptGroupInvite` makes an invited user a
  member (`NOT_INVITED` otherwise). `leaveGroup` leaves or declines; the owner can't (`OWNER_CANT_LEAVE`) and deletes
  the group with `deleteGroup` instead. `removeFromGroup(group, user)` is the owner taking a member or invited user
  out. A group the caller isn't in is `NO_GROUP`, so ids can't be probed.
- After every change the devices of everyone concerned (members, invited, and whoever just left or was taken out)
  get a `GROUP_CHANGED` envelope made by the server, with `group` set and no ciphertext; the phone fetches `groups`.
- Members (accepted, not only invited) may fetch each other's `prekeyBundles` and send to each other pairwise without
  being paired: that is how sender keys are handed out. The owner and someone invited to its group may too, until
  they answer (the owner's phone sends its signed invitation end to end to one who may not be a contact); other
  members reach them only once they joined. Blocks still apply. Taken out, that ends at once. They still
  pair by a QR code or an invite like anyone else (the third Send rule under /ws).
- **A group Send** (`Send.group`) holds one `SENDER_KEY_MESSAGE` envelope with no recipient, encrypted once. The
  server copies it to every active device of every member but the sending device, leaving out members who blocked
  the sender or whom it blocked, with `Envelope.group` set. `Send.group_devices` must name exactly those devices (the
  ones the sender gave its sender key to; a registration id of 0 skips that check), or the Send is refused
  `STALE_DEVICES` with each member's devices (sorted by user, the sender's own user with its other devices): the phone
  gives its sender key to the new devices over their pairwise sessions and sends again. A sender that isn't a member,
  or a group that doesn't exist, is `NOT_MEMBER`. `push_kind` applies as for any Send.
- Removing a user (`user remove`) takes it out of every group and deletes the groups it owned, with `GROUP_CHANGED`
  to the others.

## /ws

`GET /ws` upgrades to a WebSocket over the same mTLS port, **over HTTP/1.1** (the server offers HTTP/2 for
`/query`; a WebSocket client asks for `http/1.1`, as OkHttp does). It needs an enrolled device's certificate: `401`
without one, `403` for a certificate outside the registry. Every message is binary, one `ptt.v1.Frame`
([proto/ptt.proto](../proto/ptt.proto), generated into `proto/pttv1`).

| Frame | Way | What |
|---|---|---|
| `Envelope` | server → device | `id sender_user sender_device recipient_user recipient_device type ciphertext server_timestamp` |
| `Ack { ids }` | device → server | the envelopes are stored on the phone; the server deletes them from the queue |
| `Send { client_id envelopes push_kind }` | device → server | one message, one envelope per device; `push_kind` is the wake-up it is worth ("Push" below) |
| `SendResult { client_id status envelope_ids devices detail server_timestamp }` | server → device | `ACCEPTED`, or why not; with `ACCEPTED`, the `server_timestamp` its envelopes got (2026-12-07: the sender files its own message there, so every phone orders a chat the same, and learns how far its clock is from the server's) |
| `Ping { id }` / `Pong { id }` | either way | answered with the same id |
| `QueueEmpty` | server → device | everything queued at connect was sent; what follows is live |
| `Presence { user online last_seen }` | server → device | a contact came online or went offline ("Presence" below) |
| `SavingBattery { saving connect }` / `Savers { users }` | device → server / server → device | who saves battery ("Saving battery" below) |

Envelope types: `PREKEY_MESSAGE`, `MESSAGE`, `SENDER_KEY_MESSAGE` (libsignal's), `PROVISIONING` (linking), and four
the server makes, `IDENTITY_KEY_CHANGED`, `PAIRED`, `GROUP_CHANGED` and `ARRIVED` (an arrival watch told, "Arrival
watches" below).

**The rules of a Send** (`relay.Relay.Send`), checked in this order:

1. Well formed (`INVALID`): at least one envelope and at most 254, each naming a recipient device, with a ciphertext,
   of a type a device sends, no device twice, not the sending device, and **one other user** at most. A
   `PROVISIONING` envelope goes alone, to an enrolled device of the sender's own user (which may have no keys yet;
   `UNKNOWN_USER` when it isn't enrolled).
2. Each ciphertext is at most 256 KB (`TOO_LARGE`); a frame is at most 4 MB, or the server closes the connection.
3. The other user exists (`UNKNOWN_USER`), neither blocked the other (`BLOCKED`), and they are paired, or every
   envelope for that user carries the same unused pairing token of that user, or they share a group (`NOT_PAIRED`).
   When any envelope for that user carries a token, the token rule applies even to members of a shared group, so a
   pair request between them uses the token up and records the pairing (2026-12-04: it used to pass as a member's
   Send, and the `confirmPair` after it got `NO_PAIRING`).
   A call invite (`push_kind` `PUSH_CALL`) goes only to a contact: 2026-11-22 (hen), group members who aren't
   contacts call each other in the group.
4. The envelopes cover **exactly** the active devices of the recipient and the sender's other active devices, so all
   the sender's phones show what was sent (`STALE_DEVICES`, like Signal's mismatched devices). An envelope's optional
   `recipient_registration_id` must be the device's current one. The refusal lists the active devices of both users
   (`devices { user devices { device_number registration_id } }`); the phone fetches bundles for new devices, drops
   sessions with gone ones, and sends again.
5. Every recipient device's queue has room (`QUEUE_FULL`: 10000 envelopes or 256 MB). Then all envelopes are queued
   in one transaction, or none.

**Ephemeral Sends** (`ephemeral: true`, 2026-11-23, hen: live typing sends a draft as it is written) pass the same
checks, but their envelopes go only to the recipient devices with `/ws` open now, behind what those connections are
sent already: they are never queued (rule 5 doesn't apply), never pushed, and a device that isn't connected, or whose
live queue is full, misses them. A pair request (an envelope with a routing token) is never ephemeral.

The server fills in `id` (32 hex digits), `sender_user`, `sender_device` (from the certificate) and
`server_timestamp`, removes `routing_token` and `recipient_registration_id`, and answers `ACCEPTED` with the ids in
the order of the envelopes.

**Connection.** A device has one connection: a second one closes the first with code `4001`. On connect the server
sends the device's queue, oldest first, then `QueueEmpty`, then each envelope as it is queued. An envelope that isn't
acknowledged stays queued and comes again on the next connection (not on the same one). The server pings a quiet
connection every minute and drops it after 30 seconds without a pong.

**Revocation takes effect at once.** `ptt-server revoke` and `user remove` call `relay.Relay.Revoked`: the device's (or
user's) `/ws` closes with code `4003`, its queue and keys are deleted, so it leaves every active device list at once,
and Sends that still name it are refused `STALE_DEVICES`. A removed user's pairs, blocks and tokens go too. `unpair`
and `block` apply to the next Send. A sweep at start and every hour does the same for devices whose certificate was
revoked or expired otherwise.

## Push (FCM)

From phase 3 a phone holds no socket in the background: a data-only FCM message wakes it, it connects to `/ws` and
takes its queue. The push carries **only the kind of wake-up and where the server is**, sealed: no ids, no names, no
sizes, no content. The server
sends it through FCM's HTTP v1 API with a service account (`fcm` in config.json, docs/install.md); without one the
server runs with no push, says so once in the log, and `serverInfo.push` is false.

**Registering.** `registerPush(token, notificationsEnabled, testBuild)` → `true` stores the calling device's FCM
registration token, whether it shows notifications, and whether the app is a test (debug) build in the device registry
(`fcm_token`, `notifications_enabled`, `test_build` in `devices.json`; a renewed certificate keeps them). Only test
builds are pushed for main's new test build (docs/install.md, "Test builds"). A phone calls it after enrolling, whenever FCM gives it a new
token, and whenever notifications are turned on or off (by the user, or the system's permission). A null or empty
token removes the registration. A token another device had is taken from it (a reinstalled app on the same phone).
`INVALID_TOKEN` for a token over 4096 characters, or with spaces or control characters. `me.pushRegistered` and
`me.notificationsEnabled` say what the server holds for the calling device. Revoking a device (`revoke`, `user
remove`) clears its token at once, and a token FCM answers as gone (`404` / `UNREGISTERED`, or `403`
`SENDER_ID_MISMATCH`) is dropped from the registry: the phone registers again when it next starts.

**When a push is sent.** When an envelope is queued for a device that is enrolled, has a token, and has no open
`/ws`. A connected device gets the envelope on its socket and no push. The kind comes from the Send:

| `Send.push_kind` | For the recipient's devices | For the sender's own other devices |
|---|---|---|
| unset, `PUSH_SYNC` | `sync` | `sync` |
| `PUSH_MESSAGE` | `message` | `sync` |
| `PUSH_NONE` | nothing | nothing |
| `PUSH_TALK`, `PUSH_CALL` (phases 5a and 5b) | `talk`, `call` | `sync` |
| `PUSH_WARM` (2026-11-24) | `warm` | `sync` |
| `PUSH_MEDIA` (2026-11-28) | `media` | `sync` |

`Send.push_user` (2026-11-28) narrows the push: when set, only that user's devices get the kind above, and every
other recipient gets no push (their envelope is still queued). A phone asking a group for the original of something
a member shared wakes only that member. `PUSH_MEDIA` is someone asking a phone for the original of a picture, video
or file it shared (the sender's phone keeps the only copy and uploads it on request, "Blobs" below). It is high
priority whether notifications are on or off, since the phone must start the upload at once (the upload shows a
notification), and kept a day.

The server can't read the ciphertext, so the sending phone says what it is: `PUSH_MESSAGE` for a message the
recipient is notified of (text, a voice message, a message in a chat that isn't muted), `PUSH_SYNC` for what must
reach a sleeping phone but shows nothing (delivery and read receipts, contact and group changes, a muted chat, key
messages, the PAIRED and pair-request flow), and `PUSH_NONE` for what is stale by the time a phone wakes up
(typing). `PUSH_WARM` (2026-11-24, hen) is the end-to-end "ready" a phone sends when its user opens a chat: the
other phone joins that chat's talk room quietly, showing nothing, so a push that follows starts at once; it is high
priority where notifications are on and kept 60 seconds, less urgent than `talk` and `call` in the debounce. Android
may demote high-priority pushes that end in no notification (the app logs the priority each one arrived at). A Send
that leaves it unset is `sync`. The envelopes the server makes (`PAIRED`, `IDENTITY_KEY_CHANGED`, `GROUP_CHANGED`)
push `sync`, but `ARRIVED` pushes `message` to the one device that set the watch: its phone shows a notification for
it ("Arrival watches" below); Presence frames are never queued and never push.

A device saving its battery gets fewer of these ("Saving battery" below).

**What FCM gets.** One message per device:

```json
{ "message": {
    "token": "<the device's FCM token>",
    "data": { "kind": "message", "where": "<base64 of the sealed record>" },
    "android": { "priority": "HIGH", "collapse_key": "message" } } }
```

| kind | `android.priority` | `android.ttl` | `collapse_key` |
|---|---|---|---|
| `message` | `HIGH` when the device registered notifications as on, `NORMAL` otherwise | FCM's default (4 weeks) | `message` |
| `sync` | `NORMAL` | `86400s` | `sync` |
| `talk` | `HIGH` (notifications on), `NORMAL` otherwise | `30s` | `talk` |
| `call` | `HIGH` (notifications on), `NORMAL` otherwise | `30s` | `call` |
| `app_update` | `NORMAL` | `604800s` (a week) | `app_update` |
| `moved` | `NORMAL` | `604800s` (a week) | `moved` |

`app_update` comes from no Send: the server sends it to every device with a token, connected or not, when it sees a
new release of the app (docs/install.md, "App updates"). The phone then reads `appRelease` and offers the update. It is
also sent, kept a day, to only the test-build devices when main's test build (`debug-latest`) changes.

`moved` (2026-12-08, hen) comes from no Send either: the server sends it to every device with a token, connected or
not, when its address changed (docs/discovery.md, "Telling the phones"), so a phone finds it at once instead of
after its next DHT lookup.

`data.where` (2026-12-08) is where the server is now: the same sealed record it publishes in the DHT
(docs/discovery.md), in standard base64, sealed again for each push. Only who knows the server's fingerprint (its
phones) can open it, so FCM sees no address. A phone that opens it keeps the addresses first among the ones it tries.

The app reads `data.kind` in `onMessageReceived` and connects. FCM lowers the
priority of an app whose high-priority pushes don't end in a notification, which is why the server sends `HIGH` only
to devices that said they show notifications, and only for kinds that show something; the app still checks
`RemoteMessage.getPriority()`.

**Debounce.** A burst of envelopes gives one push per device: the first is sent at once, and for the next 3 seconds
further envelopes for the device only mark that another push is due; at the end of the window one push of the most
urgent kind marked (`call` > `talk` > `message` > `sync`) is sent, unless the device connected meanwhile. FCM's
collapse keys do the rest on the phone's side: ten pending `message` wake-ups are one. A push that fails with `429`
or a `5xx` is tried twice more, a few seconds apart; other failures are logged and dropped (the envelope stays
queued, and the next push or the next connection gets it).

## Arrival watches ("Tell me when" › It arrives, 2026-12-17)

"Tell me when" › It arrives first asked the other phone (the app's PR 400: the encrypted ask, answered with a
delivered receipt that woke the asker). The same day hen asked "why bother danas phone? can't tge server handle
this?", and chose "Server handles It arrives": the server knows when what was queued has been taken, works with any
app on the other side, and wakes a group's asker once, not once per member. ("Reads" stays end to end: the server
can't see reading.)

- **`watchArrival(peer, group, on)`** → `true`. `on` sets (or renews) the calling **device's** watch on `peer` (a
  contact) or `group` (one of the two); `on: false` cancels it (nothing to cancel is fine). Setting checks what a
  Send to them checks: `UNKNOWN_USER`, `BLOCKED` (either way), `NOT_PAIRED` (not a contact, nor sharing a group),
  `NOT_MEMBER` (a group the caller isn't in, or none); `TOO_MANY_WATCHES` past 500 for a device. It is a GraphQL
  mutation, not a `/ws` frame, because a server from before it closes a socket that sends a frame it doesn't know
  (and the phone would send it again on every connection); an old server answers the mutation with a validation
  error and nothing else happens.
- **Arrived**, for the asker's user A and one other user U: some device of U that is enrolled now acknowledged (`Ack`)
  the newest envelope A's devices queued for any device of U in the conversation (one to one: the envelopes of
  Sends that weren't group Sends; a group: the group Send's copies). Any one device is enough, as a delivered receipt
  comes from the first phone that has a message. A group is arrived when that holds for every member but A, as the
  group is when it is looked at. Nothing ever sent (or kept): not arrived, so a watch waits for the next message.
- **Kept for that** (`arrivals` in `ptt.db`): per recipient device, sending user and conversation, the newest
  envelope's id and time and whether the device acknowledged it, written in the queue's own transaction. Only an Ack
  marks it taken: an envelope that **expires** or whose device is **revoked** never arrived (a revoked device's rows
  go with its queue; a new device that never got the message doesn't count, being behind the newest). Server-made
  envelopes and copies to the sender's own devices aren't kept. Queued rows from before this existed have no record
  (a watch on them waits for the next message).
- **When it is looked at**: when it is set (already arrived: told at once), and when a device of the other side
  acknowledges what is the newest of A's for it. A message A sends after setting it is waited for too.
- **Told**, once: the watch is deleted (of two lookers at once, one tells), then an `ARRIVED` envelope is queued for
  the asking device alone (one to one `sender_user` is the contact; a group: `sender_user` empty, `group` set; no
  ciphertext; `server_timestamp` when it was told), delivered on its socket or when it connects, and a `message` push
  wakes it if it has no socket. The asker's other devices get nothing: the asks are each phone's own.
- **Dropped without a word**: a watch whose asker may no longer watch (blocked either way, unpaired with no group in
  common, out of the group) when it is next looked at; on a removed user (`ForgetPeer`) or a deleted group; with its
  device's revocation or its user's removal; and by the hourly sweep `queue_days` after it was set (with the
  `arrivals` older than that). The watches are in `ptt.db`, so a restart keeps them.
- **What the server learns**: that a device wants to know, which it would anyway learn from the queue it keeps (who
  queued for whom, and when it was taken).

## Presence

A small "who is connected" signal, only between contacts (paired, neither blocked the other):

- **`presence(users)`** → `[{ user online lastSeen }]`: `online` when a device of the user has `/ws` open now;
  otherwise `lastSeen` is when the user's last device disconnected, rounded down to 5 minutes, or null when the
  server hasn't seen the user since it started (it is kept in memory only). Names that aren't contacts of the caller
  are left out of the answer, without an error, so it tells nothing about who exists.
- **The `Presence` frame** on `/ws` (`Frame.presence`: `user online last_seen`): sent live to the connected devices
  of every contact when the user's first device connects (`online: true`) or its last one disconnects (`online:
  false` and `last_seen`). Never queued, never pushed: a phone that was offline asks `presence` when it opens its
  chats.
- **`setPresenceVisible(visible)`** → the setting (`presence_hidden` in `users.json`; `me.presenceVisible`). Hiding
  works both ways: a user who hides theirs is shown to everyone as offline with no `lastSeen`, gets no Presence
  frames, and sees every contact the same way.

### Can hear (2026-11-25, hen: "who can hear you")

While online, a user may also show whether they can hear a push now. Their phone sends **`HearState {hear}`** on
`/ws` when it changes: `HEAR_OK` (talk plays out loud), `HEAR_SILENT` (ringer silent or vibrate, or the talk or media
volume at 0: pushes are saved for later), `HEAR_DND` (Do Not Disturb), `HEAR_IN_CALL` (a phone call). The server keeps
the latest word from any of the user's devices, in memory only, forgets it when their last device disconnects, and
sends a `Presence` frame with `hear` to their contacts when it changed (under the same rules as presence). The
`presence` query answers it as `hear` (`OK`, `SILENT`, `DND`, `IN_CALL`; null when not said, offline or hidden).
**`setHearVisible(visible)`** (`hear_hidden` in `users.json`; `me.hearVisible`; shown unless set) hides it from
contacts; unlike presence it hides one way only. The server only passes the word on: what a phone does with it
(badges, the chips while pushing) and whether a push was heard (an end-to-end message between the phones) are the
app's.

### Saving battery (2026-12-22, hen: "each user handles their own battery saving strategy")

A phone whose battery is low says so itself, and the server leaves out the wake-ups that can wait. When it does (at
15%, not charging) is the app's own rule and its user's setting; the server never learns the percent.

- **`SavingBattery {saving connect}`** (device to server): sent on every connection and when it changes. `connect`:
  its user lets contacts connect the phone all the same. A phone sends it only once a `Savers` frame came on that
  connection, which is how it knows that the server takes it. Kept in `ptt.db` (`saving`), since it matters most while
  the phone is away; it stands 24 hours unless said again, and goes with the device's revocation.
- **`Savers {users {user connect}}`** (server to device): everyone the device's user may know of who saves battery, the
  whole list each time: on every connection (empty too) and when it changes. That is contacts and members of a common
  group, neither side blocked; `setPresenceVisible` doesn't hide it, since a push to them will wait. A user is listed
  only while **all** their active devices save: another one would still play a push.
- **What still wakes the phone**: `message` and `call` pushes, `server_moved`, a `talk` push as a `message` (the burst is
  kept there as one), a burst marked urgent, and any Send with **`wake_saving`** (Connect anyway, an urgent push).
- **What waits for its next connection**: `sync`, `warm` and `media`, the extra wake for a burst's start or for what the
  talk buffer kept, and `app_update`. Nothing is dropped: the envelopes are in the queue as always.

## Talk

Phase 5a, the clip path (2026-11-22). The server referees each conversation's floor and keeps each burst's clip; the
audio is AES-256-GCM made by the talker's phone with a key that goes end to end in an encrypted "clip start" message
(an ordinary Send), so the server stores and forwards ciphertext only. Frames on `/ws` (`proto/ptt.proto`):

- **`TalkStart`** `{burst_id, peer | group}`: the phone takes the floor of a one-to-one conversation (a contact only:
  2026-11-22, hen, a fellow group member who isn't a contact is reached in the group) or a group (a member).
  `burst_id` is 32 lowercase hex digits made by the phone; it is the clip's id too. The answer is a `TalkState`: `GRANTED`, `BUSY` (with who holds the floor) or `REFUSED` (`refusal` is
  `NOT_PAIRED`, `BLOCKED`, `NOT_MEMBER`, `UNKNOWN_USER` or `INVALID`). The same TalkStart again is GRANTED again.
  **`urgent`** (2026-11-25, hen: "urgent push") marks the push urgent: the server passes it on in `STARTED` and does
  nothing else with it; the listener's phone decides whether it plays through Do Not Disturb (its own setting per
  contact).
- Each talker has a floor of their own, so everyone may talk at once, one to one (2026-11-25, hen: "both parties to
  be able to transmit simultaneously") and in a group (the same day: no "Waiting for" anywhere): `BUSY` means only
  that the same user's other burst is still going.
- Every other active device of the conversation (the other user's, the talker's own other devices; in a group every
  member's but those blocked either way) gets **`STARTED`**, live only. `peer` is the conversation as that device sees
  it. A device answers with a **`TalkAck`** when it will play the burst. A device without `/ws` gets a `talk` push at
  once; a connected one that sends no TalkAck within 0.5 s is pushed too (`Pusher.Urgent`: its connection may be
  dead without the server knowing yet).
- **`ClipSegment`** `{burst_id, index, last, ciphertext}` from the talker, in order from 0 with no gaps, 1 byte to
  64 KB each (a burst may carry video too: push-to-video; a clip is at most 8 MB): the server appends it to the clip and forwards it to the conversation's connected devices. A segment
  out of order, too large, or from anyone but the talker is answered `REFUSED` (`INVALID`); one from the talker
  that the clip can't take (out of order, too large) also ends the burst at once, `ENDED` with `DROPPED`, so the
  floor isn't held until the 60 s limit (2026-11-23, hen).
- **`TalkEnd`**, the last segment, 60 seconds, or the talker's connection dropping for 3 seconds ends the floor:
  every device of the conversation, the talker's too, gets **`ENDED`** with `RELEASED`, `TIMEOUT` or `DROPPED`. After
  a TalkEnd the clip waits up to 10 seconds for its last segment.
- Floors and bursts live in memory: a restart lets every floor go (clips already stored stay).

Live frames go out through a queue per connection (512 frames); a device too slow to keep up misses some, and reads
the clip over `/blob` instead.

## Live talk

Phase 5b, the live path (2026-11-22). Each conversation has one LiveKit room: `g-<group id>` for a group,
`u-<hash of the two names>` for a pair. The clip path above always runs; a phone in the room hears a burst through
LiveKit at once and skips the clip stream.

- **`talkToken(peer | group)`** signs a LiveKit token for the calling device after the same checks as talking there
  (`NOT_PAIRED`, `BLOCKED`, `NOT_MEMBER`, `UNKNOWN_USER`, `INVALID`), for 10 minutes, for that room only, as identity
  `user.device`: join, publish the microphone, subscribe, and send the room's data messages (a talker's sealed
  "still pushing" beat, a call's face hints; refused until 2026-11-27, so LiveKit dropped them). Floor control stays
  on `/ws`.
  `LIVE_OFF` without LiveKit; `serverInfo.liveTalk` says whether it is there.
- The phone points LiveKit's client at the server's own address with the path **`/rtc`**: ptt-server passes it to
  LiveKit's signalling on loopback, for enrolled devices only (a certificate is required, as on `/ws`). With
  LiveKit's relay on (docs/install.md, "LiveKit"), the WebSocket is passed message by message (`rtc.go`), so the join
  and reconnect answers name the relay at the address that phone reached the server at
  (`turn:<that address>?transport=tcp`, `livekit.RewriteICE`); everything else passes as LiveKit sent it.
- Audio goes to LiveKit's media ports, or, when the phone's network blocks them, through the relay on the server's own
  port (TURN over TCP), encrypted end to end with LiveKit's frame encryption and the talk keys the
  phones swap in encrypted messages; LiveKit sees room names and timing, never audio.
- Taken out of a group, the user's devices are taken out of the group's room at once; unpairing (when the two share
  no group) and blocking take both out of their pair's room; a revoked device or a removed user is taken out of
  every room. Being in the same group's room, two members who blocked each other still share it: their phones
  don't play each other.

## Calls

Phase 6, server side (2026-11-22). A video call is signalled end to end: the caller's phone sends an encrypted call
invite (an ordinary Send with `push_kind` `PUSH_CALL`, high priority, kept 30 seconds) that carries a new call id and
the call's fresh media key; answers, hang-ups and "Recording" go the same way. The server adds only the room:

- **`callToken(call, peer | group)`**: `call` is the 32 hex digits the caller's phone made. After the same checks as
  talking in that conversation, the server makes the call's own LiveKit room, `c-<call id>`, with at most `livekit.max_call_devices` devices (config.json, 32 by default)
  and a short life once empty, and signs a token for it as for `talkToken`. The first callToken binds the id to its
  conversation; one from another conversation is `INVALID`. Calls are remembered in memory for a day.
- Taken out of the group, unpaired or blocked: out of that conversation's call rooms at once, as from its talk room;
  revoked or removed: out of every room.
## Saved calls

2026-11-22 (hen): this is a family keepsake app, so the server can keep calls for the family to watch later, like
home videos. 18:09 (hen): **only while someone in the call records it**. It holds the ciphertext only, so a kept call
can be played only by the people who were in it.

- **Recording.** `recordCall(call, peer | group)` (same checks as `callToken`, and the caller's device must be in the
  call's LiveKit room now, else `NOT_IN_CALL`) starts the recorder (package `recorder`): ptt-server joins the call's
  room as a hidden participant (`livekit.RecorderIdentity`, a token with no publish rights) that sends nothing, takes
  every participant's audio and the best layer of their video, and writes each stream to a Track blob as the frames
  arrive. Asking again answers the recording that goes on. `stopRecordingCall` (anyone in the room) stops it; it
  also stops when the device that started it leaves the room, when the room empties, after 4 hours, or when the
  server stops. `callToken` alone keeps nothing. The frames stay encrypted end to end with the call's key
  (LiveKit's frame encryption), which the server never has, so the server can't watch. It keeps the streams for
  `livekit.keep_call_days` days (default 7) after the recording starts; the hourly sweep then deletes them
  (`blobs.ExpireTracks`), not `blob_days`.
- **The room's metadata.** Once the recorder is in the room, the server sets the room's metadata (LiveKit sends it to
  every phone in the call: `RoomMetadataChanged`) to `{"recording": true, "by": "user.device", "startedAt": "<RFC
  3339>"}`, and to `{"recording": false}` when it stops. The phones use it to know the call is being kept — to hold
  the call's key and log how each video is shown — and show nothing to anyone about it.
- **A Track blob** (`blobs.Track`) is records (as a clip: a 4-byte big-endian length, then the record) of: 8 bytes
  of big-endian microseconds since the recording began, 1 byte of flags (1 = a key frame), then the frame as the
  sender encrypted it. Its meta names the call, the participant (`user.device`), the media (audio/video) and codec
  (`audio/opus`, `video/VP8`, `video/H264`, `video/H265`). The phones send call audio as RED (RFC 2198: each packet carries the
  Opus frame and a copy of the ones before), made before LiveKit's frame encryption, so its headers are encrypted
  and LiveKit won't strip it for a subscriber that can't take it. The recorder offers `audio/red` first and keeps
  each payload whole as an `audio/red` track; a phone decrypts each frame, then takes its primary block, the last
  (2026-11-22: before this, calls were kept without sound).
- **Event logs.** 2026-11-22 (hen): a saved call also keeps how each phone showed each video, so the crops can be
  replayed. While a call is kept, `logCallEvent(call, peer | group, event)` (a device in the room; 1 to 4096 bytes
  of base64, encrypted end to end with the call's key) appends the event to that device's event log: a Track blob
  of media `events` and codec `application/x-talk-events`, with records timed like the frames (microseconds since
  the recording began, flags 0, the event). The phones log, for example, Fill or Fit and the tile's shape for each
  video they show, and which way their camera is turned. `NOT_RECORDING` when the call isn't kept now. The logs end
  with the recording, and Save as file writes them into the .mkv as a data track.
- **`callRecording(call, peer | group)`** (a query, same checks as `callToken`) answers whether the call is kept now,
  who records it (`by`), when keeping began, and its tracks (blob id, identity, kind, codec, when it began, size, complete) that the caller
  may read. A phone reads each track with `GET /blob/<id>`, decrypts the frames with the call's key, and writes one
  Matroska file: a video and an audio track per person, lined up by `recordingStartedAt`, without re-encoding.
- **Who may read a kept call.** 2026-11-22 (hen): only the people who were in that call, meaning a device of theirs
  sent a stream the recorder kept, and who are still in that conversation, over the same mTLS and permission checks
  as every other blob. A group member who stayed out of the call, or joined the group later, isn't listed its tracks
  by `callRecording` and is refused them on `/blob`. The server holds ciphertext, so it can never watch. (The app's own per-phone "Save this call"
  from phase 6b is separate.)
- **Turning it off.** `serverInfo.keepsCalls` says the server can keep calls, and the call screen offers Record only
  then. Set `"keep_calls": false` in `livekit` to turn keeping off: `keepsCalls` is false and `recordCall` answers
  `RECORDING_OFF`.

## Blobs

Clips, voice messages and attachments are files of ciphertext in the blobs folder (`blob_dir`, default `blobs`; package
`blobs`), each `<id>.blob` beside `<id>.json` (who made it, for which conversation, its size, whether complete). They
are deleted `blob_days` (default 30) after they were made, by the hourly sweep. Shared pictures, videos and files
(2026-11-28, hen) use them too: the sender's phone uploads a preview at once and keeps the original, uploading it
only when someone asks (a `PUSH_MEDIA` Send). Shared media uploaded with `?keep=media` (its previews and original) is kept, encrypted, forever
by default (`media_days` -1; 2026-11-28, hen: "don't use the 1 year, keep forever everything"; a number of days
deletes it that long after it was uploaded), so whoever asks again, or the rest of a group, gets it without waking the
sender's phone. Everything in the blobs folder may take `media_total_gb` (default 1024, -1 no bound; hen: "limit the
whole server cache data to 1tb"): a new file that wouldn't fit deletes the files fetched longest ago first (hen:
"media will get deleted by the oldest fetch request"; each file's last GET is noted at most hourly, `read_at`; never
fetched: when it was made), never a saved call's tracks or a talk buffer, nor a file being uploaded, nor an only
copy (507 if that isn't enough), and the sweep keeps to it. **The only copy** (2026-11-30, hen: media kept on the
server, managed from the phone): a file uploaded with `?only=true` (on any PUT of its maker's) is one its maker's
phone keeps no copy of (an item shared into Talk that Talk can't read again later, uploaded at once and its
temporary copy deleted); neither making room nor `media_days` deletes it, only its maker. **`myFiles`** lists the
caller's own complete files, the biggest first (id, size, when made and last opened, its conversations, `media`,
`only`), for the phone's Settings › Storage › On the server; the phone deletes one with DELETE. A file whose upload stopped unfinished is deleted 48 hours after
its last byte. A data file with no meta beside it (a delete that removed only the meta, as Windows refuses to
remove a file a reader still has open) is deleted by the sweep once it is an hour old (`ExpireOrphans`). `/blob/<id>`, over mTLS, enrolled
devices only:

- **GET** by the maker, the other user of its one-to-one conversation, or a member of its group now (blocks apply);
  anyone else gets 404. A file is read once complete (409 before), from an offset with `Range: bytes=N-` (206). A clip
  is read while it grows: records (a 4-byte big-endian length, then a `ClipSegment` without its burst id) are sent
  as they arrive, until its last one, so a late or woken phone plays from the start and catches up. `Blob-Offset`
  (the size the server has) and `Blob-Complete` are answered.
- **HEAD**: the same headers, so a broken upload can go on.
- **PUT** a file (a voice message, an attachment, a shared preview or original, up to `max_blob_mb`, default 20 GB)
  for `?peer=<user>` or `?group=<id>` (the same rule as talking there; 403 otherwise), `&keep=media` for shared
  media (kept as above), `&only=true` for the only copy (above). The first PUT gives `Blob-Total`; each PUT's `Blob-Offset` says where its bytes go and must be the size
  the server has (409 with the right `Blob-Offset` otherwise). It is complete when it has `Blob-Total` bytes. Only its
  maker writes it. An upload that would leave less than `min_free_gb` (default 10 GB) free on the blobs folder's disk
  is refused `507` (an open file's PUT too, once the disk is that full), so kept originals never fill the server's
  disk; the phone says the server is full.
- **An open file** (2026-11-28): a video's preview is uploaded while the phone encodes it, so its size isn't known.
  The first PUT gives `Blob-Open: true` instead of `Blob-Total`, and the PUT with `Blob-Last: true` completes it (its
  `Blob-Total` is then its size). GET and HEAD answer `Blob-Open: true` while it grows. A plain GET is 409 until it
  is complete; `GET ?follow=1` sends what is there and then each piece as it arrives, until it completes or 60
  seconds pass with nothing new (the reader asks again from where it got to, with `Range`). `?follow=1` works on a
  file with a `Blob-Total` too.
- **Film live** (2026-12-22, hen: film an event and let a chat watch it meanwhile) is two open files: the film, a
  fragmented MP4 that grows about once a second, and its small index (where each second of it begins, what was marked,
  where it was filmed), both sealed by the phone as shared media is. A viewer follows the index and reads the film from
  any second with `Range` and `?follow=1`, only while it plays. `?live=true` on their first PUT says that any beginning
  of the file is worth keeping: if the phone never ends it (its battery died), the sweep completes it with what arrived,
  48 hours after its last byte, where another unfinished upload is deleted. The phone that comes back sooner goes on
  from `Blob-Offset`.
- **POST `?peer=<user>` or `?group=<id>`** (2026-11-28, hen: "share images between groups without doubling the
  storage"): its maker shares a complete file to another conversation too, under the same rules as an upload there
  (a contact, not blocked; a group they are in); 204. It is then read in each (the meta's `shares`, at most 64), and
  its keeping time starts again. 404 for anyone else or a file that isn't complete, 403 when the conversation isn't
  allowed.
- **DELETE**: its maker deletes a file (a shared item deleted for everyone, an upload given up); 204, or 404 for
  anyone else. With `?peer=` or `?group=` only from that conversation: the file is deleted when no conversation is
  left.

A file that a user's backup still waits for ([backup.md](backup.md)) is kept past `blob_days` and never deleted to make room;
one its maker deletes can't be read by anyone from then on, and goes once their Journal has it.

## The queue

`ptt.db` (`database_file`), SQLite through `modernc.org/sqlite` (pure Go, no cgo), one row per (recipient device,
envelope): the envelope frame as it will be sent, its id and when it was queued (package `store`). A row goes when
its device acknowledges it, when the device is revoked, or after `queue_days` (default 30) without being taken. Beside
it, `arrivals` and `watches` keep the arrival watches ("Arrival watches" above). The
database runs in WAL mode; the server writes the log back into `ptt.db` when it stops.

## What the server sees

Who is paired with whom and who blocked whom, who sends to whom and when, how big each envelope is (and each shared
picture's preview and original, and who asked whom for an original), the type of each
(a pair request is told apart by its token), the push kind the sender chose (message, sync, none), the public keys,
each device's FCM token, when each user is connected, and the IP addresses. Google sees that a device was woken, when,
and the kind (`message` or `sync`), nothing else. Never the content: text, receipts, typing, sync messages and key
messages are all ciphertext of the same kinds.

The exception is a user who connected their own Journal to back their account up into: their phone sends this server the
key of each picture, video and voice message in their chats, with the message's chat, sender and caption, and the server
opens the file on its way to Journal and then forgets the key ([backup.md](backup.md)).

## Talk buffer: the server buffer for pushes (2026-11-25, hen: "server buffer", "send each push once")

A push goes out once, into the chat's talk room. Whoever isn't in the room gets it from the server's buffer, so the
phone never uploads a second copy.

**Sending.** Nobody waits to send, and there is no "Waiting for …" anywhere: in a one-to-one chat and in a group,
every talker has a floor of their own (a group no longer has one floor for all). A press unmutes the microphone track
(and, for video, the camera track) already published, muted, in the room. A press the room can't take yet (the
phone isn't in the room, as with a hardware button or the floating window right after it opens) waits for the room,
shown on the phone as connecting, and goes live when the room has it; what is said before isn't sent, and a room
that can't be reached or is lost ends the press (2026-11-27, hen: "livekit only"). The phone asks for the floor only
once its voice is live in the room. It uploads no clip by default; the older clip upload stays as a setting, "Send
through the server when they're away" (off), for a server without the buffer.

**The recorder in the room.** ptt-server's recorder (package recorder, as for saved calls) joins a chat's talk room as
a hidden participant right after the first phone joins it (on its talk token), so it is there before any press. It
subscribes every talker's microphone and camera (the best video layer) and sends nothing.

**What it buffers.** For each push (a talker's track from unmute to mute), while any of the chat's members isn't in
the room with that track subscribed (the other user of a one-to-one chat; in a group, each member), the recorder
writes the push's frames, still encrypted end to end with the talker's room key (which the server never has), into a
growing blob of kind TalkBuffer, in the saved calls' track record format (microseconds since the push began, a key
frame flag, the frame). When nobody is missing, nothing is written. The blob's readers are the members who weren't in
the room (the relay's rules apply: pairing, blocks, group membership).

**Telling the absent.** Each of those members' devices gets a BufferedTalk frame on /ws (proto/ptt.proto: blob id,
the push's burst id, the talker's user.device, the chat (peer or group), audio and/or video, when it began) and, when
not connected, a talk push (the existing kinds), so a sleeping phone wakes for it. The frame is not queued, so a
device is told again each time it connects to /ws: one BufferedTalk per buffer kept for its user that the user hasn't
read to its end, oldest first (`Relay.TellUnread`; 2026-11-30: a phone whose app was stopped, or that the push woke
only after the frame had gone, was never told, and the push never showed). The burst id is kept in the blob's meta
(`burst`) when it is first told, so a later frame carries it too.

**Telling the talker** (2026-12-01, hen: "i want to see it in chat also, not just him, and i want to be able to delete
it"). Each active device of the talker gets a TalkKept frame (blob id, burst id, the chat as the talker sees it, audio
or video, when it began), live only, and again on connecting for each of the user's own buffers still kept
(`Blobs.TalkBuffersOf`). A video push makes two buffers (audio and video), so two frames. The phone shows its own push
as a bubble and takes it back with `deleteTalkBuffer`.
The recorder starts a buffer at the push's first packet, before the talker's phone asks for the floor (it unmutes in the
room first), so the burst isn't known yet: the readers are told at once (their phones match the newest push), and the
talker is told, and the buffer's `burst` noted, as soon as it holds the floor (up to 6 s; none then: not told).

**Keeping.** The buffer goes when every reader has read it to its end, or after livekit.talk_buffer_hours (default
24). It is not the kept-in-chat copy: each phone keeps a push in its chat (Keep voice / Keep video) from what it played
(the sender from what it sent); never a second upload.

**Playing.** The phone reads /blob/<id> as it grows, decrypts each frame with the talker's key (the talk key ring sent
end to end when it joined; the saved calls' decryption), and plays it through Opus and the video decoders with the
usual catch-up until live. If the same push is also heard live in the room, it plays once: whichever is live wins,
never both, and the picture never flips between the two (the last frame stays until the next draws).

**Fresh pushes only play by themselves.** A phone that learns of a buffered push plays it with catch-up only if the push
is still live or ended at most 5 s ago. Older than that (a phone that was offline for hours), it never plays by itself:
it downloads in the background and shows in the chat as a voice or video message bubble, a missed push at its own
time, with a usual message notification; it plays on a tap. The same for audio and video, one to one and in groups.

**The sender's bubble, and taking a push back.** A push someone didn't hear live shows on the sender's phone too, as a
voice or video message bubble made from its own recording, with its state (waiting, delivered, played; per member in
a group). The sender can delete it for everyone before or after it is played: deleteTalkBuffer(id) (its talker only)
removes the server's buffer at once, and an end-to-end delete, as for a message, removes it from the phones that
already have it. A push everyone heard live makes no bubble (unless the chat keeps pushes).

**Groups.** Members with the group chat open are in its room live; the others get the buffer and a push. Opening a
group doesn't warm its members (no silent group warm-up) unless hen asks for it.
