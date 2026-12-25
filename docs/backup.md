# Backup into Journal

A user can have their whole Talk account kept in their own Journal server, readable there, forever, with no key to keep
(2026-12-25, hen: "keep everything forever and avoid saving an encryption key because the key can be destroyed"). The two
servers stay two programs, on one computer or two. The phones talk only to this one; this one hands the files over
(package `backup`; Journal's side is journal-server-go `docs/talk.md`).

Built: connecting, and the pictures, videos and voice messages of the user's chats. Not yet: texts, pushes, saved calls,
restoring an account from Journal.

**It changes what this server may see, only for a user who connects a Journal.** Until then no key ever comes here, as
before. For a user who did, their phone sends the key of each file they sent or received, one file at a time, and this
server opens the file on its way to Journal. So a contact's picture is opened too, as it could be on the user's own phone.
The key is never that of a message or a chat, the opened file is never written to disk here, and the key is overwritten in
the database once Journal has the file.

## Connecting

1. The user says yes in the Journal app, which makes a link, `ptt://journal?code=…&id=…&key=…&address=…&user=…`: a code
   for one use within 10 minutes, the Journal server's id, its key in the DHT and its addresses. It opens in Talk, or is
   scanned there as a QR code.
2. The phone calls `connectJournal(link)`. This server connects to the addresses, taking only a server whose key has that
   id, and trades the code and a certificate request for a certificate (`POST /talk/enroll`). That pass reaches only the
   user's Talk deliveries in Journal: not their photos.
3. It is kept in `journals.json` (`journals_file`), with its private key: **a secret**, as `certs/` is.

The connection is the account's, not a phone's, so a user's other phones and their next one have it. There is one at a
time: another takes its place. `disconnectJournal`, or Disconnect in Journal, ends it; what was saved stays in Journal.
Removing a user from this server ends it too. After five links that didn't work in a minute the
next is refused (`RATE_LIMITED`).

A link comes from a phone, so the server never connects to loopback, link-local or multicast addresses for one, also when
a name leads there: it can't be made to knock on its own computer's hidden services. A Journal on this same computer is
reached by the computer's address in the home network.

Every 6 hours, and when there is something to send, the server asks Journal how it is, learns its addresses, and renews
the certificate in its last 30 days. When no known address answers it looks in the DHT (`Node.LookupJournal`, with
Journal's salt and seal; [discovery.md](discovery.md)).

## Files

The phone calls `backUpFiles` with, for each file: its blob, its key, how it was sealed (`part`), its name, kind, size in
pixels, when it was taken, the message it was in, and for a preview its original's sha256. The answers:

| State | What it means | What the phone does |
| --- | --- | --- |
| `WAITING` | The key is here; the file goes when it can | Asks again later (`backupStates`) |
| `SAVED` | Journal said it keeps it | Takes it off its list |
| `GONE` | This server doesn't have the file, or the user may not read it | May upload it again |
| `FAILED` | The key doesn't open it, or Journal won't take it | Asking again tries again |

- **What a user may back up** is what they may read (`Relay.MayRead`), with the file's key.
- **Order and retries.** Each user's files go one after another, oldest first, and no user waits for another's Journal.
  When Journal doesn't answer, everything waits and is tried again after a minute, then 2, 4 and so on up to an hour;
  `Backup.problem` says why. Nothing is dropped. A big file goes on from the piece where it broke off. A file still being
  uploaded by its sender waits until it is whole.
- **Files that wait aren't deleted.** Neither `blob_days` nor making room deletes one (`blobs.Store.SetHeld`), for at most
  90 days, so a Journal that never comes back can't fill the disk. When its maker deletes it for everyone, nobody can read
  it any more from that moment, and the file itself goes once Journal has it. A removed user's own files go at once.
- At most 10,000 files of a user wait at a time (`BACKUP_FULL`), and one call names at most 100.

**What Journal gets** is the file as it was before the phone sealed it: a picture's preview (JPEG XL), a video's 1080p clip
(MP4), an original as it is. A voice message, which is only Opus packets here, becomes an Ogg Opus file (`backup/ogg.go`),
always the same bytes for the same message, so Journal knows it again. A film its phone never ended is sent as far as it
came. Journal keeps one file of each thing: it answers `kept` for bytes it has, and an original takes its preview's place.

The database's `backup` table has one row per file and message. Once a file is saved, gone or failed the row keeps only
that and its hash: the key and what the message said are deleted, overwritten with zeros (`secure_delete`), and SQLite's
log is emptied.

## Code

- `backup/`: `backup.go` (`Service`: connecting, the waiting files, `Run`), `journal.go` (the Journal API's client),
  `links.go` (`journals.json`, reading a link), `open.go` (opening what the phones sealed), `ogg.go`.
- `store/backup.go` (the table), `blobs` (`SetHeld`, `ForBackup`), `graph/schema/backup.graphql`.
- The sealed formats are the app's (`MediaCrypto.kt`, `ClipCrypto.kt`): `TestTheAppsFormat` and the app's own tests check
  the same hashes, so they change together.
- Tests: `serve_backup_test.go` (through the server, against a Journal made for the test), `backup/open_test.go`.
