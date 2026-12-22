package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/blobs"
	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/relay"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// pairedForMedia is hen and dana, paired, with eli enrolled but no contact.
func pairedForMedia(t *testing.T, env *testEnv) (hen, dana, eli *phone) {
	t.Helper()
	env.addUsers(t, "hen", "dana", "eli")
	hen, dana, eli = env.phone(t, "hen"), env.phone(t, "dana"), env.phone(t, "eli")
	env.uploadKeys(t, hen, ecKey())
	env.uploadKeys(t, dana, ecKey())
	henSocket := env.socket(t, hen)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)
	return
}

// A shared original can be bigger than the old 100 MB limit (2026-11-28, hen: share videos), up to max_blob_mb.
func TestBlobOverTheOldLimit(t *testing.T) {
	env := newTestEnv(t)
	hen, _, _ := pairedForMedia(t, env)
	resp, _ := env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana&keep=media",
		map[string]string{relay.HeaderTotal: "5368709120"}, []byte("the first bytes"))
	if resp.StatusCode != 200 || resp.Header.Get(relay.HeaderOffset) != "15" {
		t.Fatalf("a 5 GB original: %d %v", resp.StatusCode, resp.Header)
	}
	over := int64(blobs.DefaultMaxFileBytes) + 1
	resp, _ = env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana",
		map[string]string{relay.HeaderTotal: strconv.FormatInt(over, 10)}, []byte("x"))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("over max_blob_mb: %d", resp.StatusCode)
	}
}

// An open file (a video's preview uploaded while the phone encodes it): no Blob-Total, readers follow it with
// ?follow=1 as it grows, and Blob-Last ends it. Without follow it is 409 until then. Its maker may DELETE it.
func TestBlobOpenFileIsFollowedAsItGrows(t *testing.T) {
	env := newTestEnv(t)
	hen, dana, eli := pairedForMedia(t, env)
	id := burstID()
	resp, _ := env.blobRequest(t, hen, http.MethodPut, id+"?peer=dana", map[string]string{relay.HeaderOpen: "true"}, []byte("part one|"))
	if resp.StatusCode != 200 || resp.Header.Get(relay.HeaderOpen) != "true" || resp.Header.Get(relay.HeaderComplete) != "false" {
		t.Fatalf("the first part: %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ := env.blobRequest(t, dana, http.MethodGet, id, nil, nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("GET without follow while it grows: %d", resp.StatusCode)
	}

	// dana follows it; hen's next parts arrive in the same response.
	req, _ := http.NewRequest(http.MethodGet, env.public.URL+"/blob/"+id+"?follow=1", nil)
	got := make(chan []byte, 1)
	go func() {
		r, err := dana.client.Do(req)
		if err != nil {
			got <- nil
			return
		}
		defer r.Body.Close()
		data, _ := io.ReadAll(r.Body)
		got <- data
	}()
	time.Sleep(100 * time.Millisecond)
	env.blobRequest(t, hen, http.MethodPut, id, map[string]string{relay.HeaderOffset: "9"}, []byte("part two|"))
	resp, _ = env.blobRequest(t, hen, http.MethodPut, id, map[string]string{relay.HeaderOffset: "18", relay.HeaderLast: "true"}, []byte("the end"))
	if resp.StatusCode != 200 || resp.Header.Get(relay.HeaderComplete) != "true" || resp.Header.Get(relay.HeaderTotal) != "25" {
		t.Fatalf("the last part: %d %v", resp.StatusCode, resp.Header)
	}
	select {
	case data := <-got:
		if string(data) != "part one|part two|the end" {
			t.Fatalf("what the follower read: %q", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the follower never finished")
	}
	if resp, data := env.blobRequest(t, dana, http.MethodGet, id, map[string]string{"Range": "bytes=9-"}, nil); resp.StatusCode != http.StatusPartialContent || string(data) != "part two|the end" {
		t.Fatalf("a range of the finished file: %d %q", resp.StatusCode, data)
	}

	// Only its maker deletes it.
	for _, p := range []*phone{dana, eli} {
		if resp, _ := env.blobRequest(t, p, http.MethodDelete, id, nil, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("DELETE by %s: %d", p.user, resp.StatusCode)
		}
	}
	if resp, _ := env.blobRequest(t, hen, http.MethodDelete, id, nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE by its maker: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, dana, http.MethodGet, id, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET after DELETE: %d", resp.StatusCode)
	}
}

// A film sent while it is filmed (?live=true): readers join it anywhere, and one its phone never ended is kept as far as it
// came, where another unfinished upload is deleted.
func TestALiveFilmIsJoinedAnywhereAndKeptWhenItsPhoneIsGone(t *testing.T) {
	env := newTestEnv(t)
	hen, dana, _ := pairedForMedia(t, env)
	film, clip := burstID(), burstID()
	open := map[string]string{relay.HeaderOpen: "true"}
	env.blobRequest(t, hen, http.MethodPut, film+"?peer=dana&keep=media&live=true", open, []byte("one|two|"))
	env.blobRequest(t, hen, http.MethodPut, clip+"?peer=dana&keep=media", open, []byte("half"))

	// dana joins at the second part while it grows, and gets the third.
	req, _ := http.NewRequest(http.MethodGet, env.public.URL+"/blob/"+film+"?follow=1", nil)
	req.Header.Set("Range", "bytes=4-")
	resp, err := dana.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	env.blobRequest(t, hen, http.MethodPut, film, map[string]string{relay.HeaderOffset: "8"}, []byte("three|"))
	got := make([]byte, len("two|three|"))
	if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != "two|three|" {
		t.Fatalf("joined in the middle: %q %v", got, err)
	}

	// Three days on the phone hasn't come back.
	env.relay.Blobs.SetClock(func() time.Time { return time.Now().Add(72 * time.Hour) })
	if n := env.relay.Blobs.Expire(time.Time{}, time.Time{}); n != 1 {
		t.Fatalf("%d deleted, wanted the clip only", n)
	}
	if resp, data := env.blobRequest(t, dana, http.MethodGet, film, nil, nil); resp.StatusCode != 200 || string(data) != "one|two|three|" {
		t.Fatalf("the film its phone left: %d %q", resp.StatusCode, data)
	}
	if _, ok := env.relay.Blobs.Get(clip); ok {
		t.Fatal("an ordinary unfinished upload was kept")
	}
	// It can't grow any more.
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, film, map[string]string{relay.HeaderOffset: "14"}, []byte("four")); resp.StatusCode != http.StatusConflict && resp.StatusCode != 200 {
		t.Fatalf("a PUT after it was ended: %d", resp.StatusCode)
	}
	if _, data := env.blobRequest(t, dana, http.MethodGet, film, nil, nil); string(data) != "one|two|three|" {
		t.Fatalf("it grew after its end: %q", data)
	}
}

// A shared original (?keep=media) is kept media_days after it was uploaded (2026-11-28, hen: 30), other files
// blob_days; an upload left unfinished goes after 48 hours without a byte.
func TestSharedOriginalsAreKeptMediaDays(t *testing.T) {
	env := newTestEnv(t)
	hen, _, _ := pairedForMedia(t, env)
	original, preview, broken := burstID(), burstID(), burstID()
	env.blobRequest(t, hen, http.MethodPut, original+"?peer=dana&keep=media", map[string]string{relay.HeaderTotal: "8"}, []byte("original"))
	env.blobRequest(t, hen, http.MethodPut, preview+"?peer=dana", map[string]string{relay.HeaderTotal: "7"}, []byte("preview"))
	env.blobRequest(t, hen, http.MethodPut, broken+"?peer=dana", map[string]string{relay.HeaderTotal: "100"}, []byte("half"))
	if m, _ := env.relay.Blobs.Get(original); m.Keep != blobs.KeepMedia {
		t.Fatalf("?keep=media wasn't kept: %+v", m)
	}

	now := time.Now()
	sweep := func(daysOn, blobDays, mediaDays int) int {
		at := now.Add(time.Duration(daysOn) * 24 * time.Hour)
		return env.relay.Blobs.Expire(at.Add(-time.Duration(blobDays)*24*time.Hour), at.Add(-time.Duration(mediaDays)*24*time.Hour))
	}
	// An unfinished upload isn't swept while it is fresh.
	if n := sweep(0, 10, 30); n != 0 {
		t.Fatalf("at once: %d deleted", n)
	}
	// With blob_days 10 and media_days 30: twenty days on, the preview (and the unfinished upload) go and the
	// original stays.
	if n := sweep(20, 10, 30); n != 2 {
		t.Fatalf("twenty days on: %d deleted", n)
	}
	if _, ok := env.relay.Blobs.Get(preview); ok {
		t.Fatal("the preview outlived blob_days")
	}
	if _, ok := env.relay.Blobs.Get(original); !ok {
		t.Fatal("the original went before media_days")
	}
	// Thirty-one days on: the original goes.
	sweep(31, 10, 30)
	if _, ok := env.relay.Blobs.Get(original); ok {
		t.Fatal("the original outlived media_days")
	}
}

// Shared media is kept forever by default (2026-11-28, hen: "keep forever everything"): a zero mediaBefore never
// deletes it, while other files still go after blob_days.
func TestSharedMediaIsKeptForever(t *testing.T) {
	env := newTestEnv(t)
	hen, _, _ := pairedForMedia(t, env)
	media, clip := burstID(), burstID()
	env.blobRequest(t, hen, http.MethodPut, media+"?peer=dana&keep=media", map[string]string{relay.HeaderTotal: "5"}, []byte("media"))
	env.blobRequest(t, hen, http.MethodPut, clip+"?peer=dana", map[string]string{relay.HeaderTotal: "5"}, []byte("voice"))
	env.relay.Blobs.Expire(time.Now().Add(10*365*24*time.Hour), time.Time{})
	if _, ok := env.relay.Blobs.Get(media); !ok {
		t.Fatal("shared media went with time")
	}
	if _, ok := env.relay.Blobs.Get(clip); ok {
		t.Fatal("a voice message outlived blob_days")
	}
}

// Everything in the blobs folder keeps within media_total_gb (2026-11-28, hen: "limit the whole server cache data to
// 1tb"): a new file that wouldn't fit deletes the one fetched longest ago first ("media will get deleted by the
// oldest fetch request"); one bigger than the whole bound is refused 507, deleting nothing.
func TestTheBlobsFolderKeepsWithinItsTotal(t *testing.T) {
	env := newTestEnv(t)
	hen, dana, _ := pairedForMedia(t, env)
	env.relay.Blobs.MaxTotal = 20
	first, second, third := burstID(), burstID(), burstID()
	for _, id := range []string{first, second, third} {
		if resp, _ := env.blobRequest(t, hen, http.MethodPut, id+"?peer=dana&keep=media", map[string]string{relay.HeaderTotal: "8"}, []byte("12345678")); resp.StatusCode != 200 {
			t.Fatalf("PUT: %d", resp.StatusCode)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := env.relay.Blobs.Get(first); ok {
		t.Fatal("the oldest file stayed past the total")
	}
	// Dana fetches the second: now the third is the one fetched longest ago.
	if resp, _ := env.blobRequest(t, dana, http.MethodGet, second, nil, nil); resp.StatusCode != 200 {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
	for _, id := range []string{second, third} {
		if _, ok := env.relay.Blobs.Get(id); !ok {
			t.Fatal("a newer file went")
		}
	}
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana", map[string]string{relay.HeaderTotal: "21"}, []byte("x")); resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("a file bigger than the whole bound: %d", resp.StatusCode)
	}
	// Lowered: the sweep keeps to it.
	env.relay.Blobs.MaxTotal = 8
	env.relay.Blobs.Expire(time.Now().Add(-365*24*time.Hour), time.Now().Add(-365*24*time.Hour))
	if _, ok := env.relay.Blobs.Get(third); ok {
		t.Fatal("the sweep didn't keep to the total, by last fetch")
	}
	if _, ok := env.relay.Blobs.Get(second); !ok {
		t.Fatal("the sweep took the one fetched last")
	}
}

// A request for a shared original (2026-11-28): PUSH_MEDIA is high priority even with notifications off (the phone
// starts an upload), kept a day; push_user wakes only that user's devices.
func TestAMediaPushWakesOnlyPushUser(t *testing.T) {
	env, fcm := newPushEnv(t)
	_, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	env.registerPush(t, danaPhone, "dana-token", false)
	env.registerPush(t, henTablet, "tablet-token", true)
	env.closeSocket(t, danaSocket, danaPhone)
	env.closeSocket(t, tabletSocket, henTablet)

	send := &pb.Send{ClientId: "media", PushKind: pb.PushKind_PUSH_MEDIA, PushUser: "dana"}
	for _, d := range []store.Device{dev(danaPhone), dev(henTablet)} {
		send.Envelopes = append(send.Envelopes, &pb.Envelope{RecipientUser: d.User, RecipientDevice: uint32(d.Number),
			Type: pb.Envelope_MESSAGE, Ciphertext: []byte("ciphertext")})
	}
	henSocket.write(t, &pb.Frame{Kind: &pb.Frame_Send{Send: send}})
	if r := henSocket.next(t, "send_result").GetSendResult(); r.Status != pb.SendResult_ACCEPTED {
		t.Fatalf("send: %v", r)
	}
	m := fcm.next(t)
	if m.Token != "dana-token" || m.Data["kind"] != "media" || m.Android.Priority != "HIGH" || m.Android.TTL != "86400s" {
		t.Fatalf("dana's media push: %+v", m)
	}
	fcm.none(t, pushWindow+100*time.Millisecond) // hen's tablet isn't push_user: no push
}

// An upload that would leave less than min_free_gb free on the disk is refused 507 (2026-11-28, hen), and an open
// file stops growing once the disk is that full.
func TestUploadsLeaveTheDiskRoom(t *testing.T) {
	env := newTestEnv(t)
	hen, _, _ := pairedForMedia(t, env)
	free := int64(1 << 30)
	env.relay.Blobs.MinFree = 100 << 20
	env.relay.Blobs.Free = func() int64 { return free }
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana", map[string]string{relay.HeaderTotal: "1000"}, []byte("small")); resp.StatusCode != 200 {
		t.Fatalf("a small upload: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana", map[string]string{relay.HeaderTotal: strconv.FormatInt(free, 10)}, []byte("big")); resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("an upload that would fill the disk: %d", resp.StatusCode)
	}
	id := burstID()
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, id+"?peer=dana", map[string]string{relay.HeaderOpen: "true"}, []byte("part")); resp.StatusCode != 200 {
		t.Fatalf("an open file: %d", resp.StatusCode)
	}
	free = 50 << 20
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, id, map[string]string{relay.HeaderOffset: "4"}, []byte("more")); resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("an open file on a full disk: %d", resp.StatusCode)
	}
}

// A picture shared again to another conversation is the same file on the server (2026-11-28, hen: "share images
// between groups without doubling the storage"): its maker shares it there, it is read in each, and deleting it from
// one conversation leaves it in the others until none is left.
func TestABlobIsSharedToAnotherConversationOnce(t *testing.T) {
	env := newTestEnv(t)
	hen, dana, eli := pairedForMedia(t, env)
	id := burstID()
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, id+"?peer=dana", map[string]string{relay.HeaderTotal: "7"}, []byte("preview")); resp.StatusCode != 200 {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, eli, http.MethodGet, id, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("eli read a blob of hen and dana's: %d", resp.StatusCode)
	}
	// Only to a contact: eli isn't one yet.
	if resp, _ := env.blobRequest(t, hen, http.MethodPost, id+"?peer=eli", nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("shared to a stranger: %d", resp.StatusCode)
	}
	env.uploadKeys(t, eli, ecKey())
	env.pair(t, eli, []store.Device{dev(eli)}, hen, env.socket(t, hen))
	// Only its maker shares it.
	if resp, _ := env.blobRequest(t, dana, http.MethodPost, id+"?peer=eli", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("dana shared hen's blob: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, hen, http.MethodPost, id+"?peer=eli", nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("share: %d", resp.StatusCode)
	}
	for _, p := range []*phone{dana, eli} {
		if resp, data := env.blobRequest(t, p, http.MethodGet, id, nil, nil); resp.StatusCode != 200 || string(data) != "preview" {
			t.Fatalf("read after the share: %d %q", resp.StatusCode, data)
		}
	}
	// Deleted from dana's chat: eli still reads it; from eli's too: gone.
	env.blobRequest(t, hen, http.MethodDelete, id+"?peer=dana", nil, nil)
	if resp, _ := env.blobRequest(t, dana, http.MethodGet, id, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("dana still reads it: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, eli, http.MethodGet, id, nil, nil); resp.StatusCode != 200 {
		t.Fatalf("eli lost it: %d", resp.StatusCode)
	}
	env.blobRequest(t, hen, http.MethodDelete, id+"?peer=eli", nil, nil)
	if _, ok := env.relay.Blobs.Get(id); ok {
		t.Fatal("the blob outlived its last conversation")
	}
}

// A user deleting their own account from the app (deleteAccount, 2026-11-30, hen) is removed as `user remove` does,
// and the encrypted files they made go with them; a file a contact sent them stays the contact's.
func TestDeleteAccountDeletesTheUsersBlobs(t *testing.T) {
	env := newTestEnv(t)
	hen, dana, _ := pairedForMedia(t, env)
	put := func(p *phone, peer string) string {
		id := burstID()
		body := []byte("sealed bytes")
		resp, _ := env.blobRequest(t, p, http.MethodPut, id+"?peer="+peer+"&keep=media",
			map[string]string{relay.HeaderTotal: strconv.Itoa(len(body))}, body)
		if resp.StatusCode != 200 {
			t.Fatalf("upload: %d", resp.StatusCode)
		}
		return id
	}
	hens, danas := put(hen, "dana"), put(dana, "hen")

	if r := env.graphql(t, hen.client, `mutation { deleteAccount }`, nil); string(r.Data["deleteAccount"]) != "true" {
		t.Fatalf("deleteAccount: %s %+v", r.Data["deleteAccount"], r.Errors)
	}
	if env.users.Find("hen") != nil {
		t.Fatal("hen is still a user")
	}
	if _, ok := env.relay.Blobs.Get(hens); ok {
		t.Fatal("hen's file is still on the server")
	}
	if _, ok := env.relay.Blobs.Get(danas); !ok {
		t.Fatal("dana's file to hen should stay dana's")
	}
	if env.book.Paired("hen", "dana") {
		t.Fatal("the deleted user is still paired")
	}
	if r := env.graphql(t, hen.client, `{ me { user } }`, nil); len(r.Errors) == 0 && r.Data != nil && string(r.Data["me"]) != "null" {
		t.Fatalf("the deleted account's certificate still works: %s", r.Data["me"])
	}
}

// The only copy (2026-11-30, hen: media kept on the server, managed from the phone): a file its maker's phone keeps
// no copy of (?only=true) is never deleted to make room nor by media_days; myFiles lists the caller's own files, the
// biggest first, and its maker deletes one with DELETE.
func TestTheOnlyCopyStaysAndItsMakerManagesIt(t *testing.T) {
	env := newTestEnv(t)
	hen, dana, _ := pairedForMedia(t, env)
	env.relay.Blobs.MaxTotal = 20
	only, small, other := burstID(), burstID(), burstID()
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, only+"?peer=dana&keep=media&only=true", map[string]string{relay.HeaderTotal: "10"}, []byte("0123456789")); resp.StatusCode != 200 {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	time.Sleep(5 * time.Millisecond)
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, small+"?peer=dana&keep=media", map[string]string{relay.HeaderTotal: "4"}, []byte("1234")); resp.StatusCode != 200 {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, dana, http.MethodPut, other+"?peer=hen&keep=media", map[string]string{relay.HeaderTotal: "2"}, []byte("12")); resp.StatusCode != 200 {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}

	r := env.graphql(t, hen.client, `{ myFiles { id size peers groups media only } }`, nil)
	var files []struct {
		ID     string
		Size   int
		Peers  []string
		Groups []string
		Media  bool
		Only   bool
	}
	if err := json.Unmarshal(r.Data["myFiles"], &files); err != nil || len(r.Errors) > 0 {
		t.Fatalf("myFiles: %s %+v %v", r.Data["myFiles"], r.Errors, err)
	}
	if len(files) != 2 || files[0].ID != only || !files[0].Only || files[0].Size != 10 || files[1].ID != small ||
		files[1].Only || !files[1].Media || len(files[0].Peers) != 1 || files[0].Peers[0] != "dana" {
		t.Fatalf("myFiles: %+v", files)
	}

	// Full: a new upload makes room from the others, never the only copy, though it was fetched longest ago.
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana", map[string]string{relay.HeaderTotal: "8"}, []byte("12345678")); resp.StatusCode != 200 {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	if _, ok := env.relay.Blobs.Get(only); !ok {
		t.Fatal("making room deleted the only copy")
	}
	if _, ok := env.relay.Blobs.Get(small); ok {
		t.Fatal("making room kept the file fetched longest ago")
	}
	// More than room without it: refused, the only copy kept.
	if resp, _ := env.blobRequest(t, hen, http.MethodPut, burstID()+"?peer=dana", map[string]string{relay.HeaderTotal: "15"}, []byte("x")); resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("an upload that only the only copy's room would fit: %d", resp.StatusCode)
	}
	env.relay.Blobs.Expire(time.Now().Add(365*24*time.Hour), time.Now().Add(365*24*time.Hour))
	if _, ok := env.relay.Blobs.Get(only); !ok {
		t.Fatal("media_days deleted the only copy")
	}

	// Someone else can't delete it; its maker can.
	if resp, _ := env.blobRequest(t, dana, http.MethodDelete, only, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("dana's DELETE: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, hen, http.MethodDelete, only, nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: %d", resp.StatusCode)
	}
	if _, ok := env.relay.Blobs.Get(only); ok {
		t.Fatal("its maker's DELETE kept it")
	}
}
