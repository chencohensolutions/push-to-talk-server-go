package main

import (
	"testing"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/blobs"
	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/recorder"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// A push kept while its reader's phone was away (2026-11-30: testbot2's app was stopped, the BufferedTalk frame went
// nowhere and the push never showed): the phone is told when it connects, until it has read the push to its end.
func TestAKeptPushIsToldWhenTheReaderConnects(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana")
	hen, dana := env.phone(t, "hen"), env.phone(t, "dana")
	env.uploadKeys(t, hen, ecKey())
	env.uploadKeys(t, dana, ecKey())
	henSocket := env.socket(t, hen)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)
	danaSocket := env.socket(t, dana)
	env.closeSocket(t, danaSocket, dana)

	started := time.Now().Add(-time.Minute).UTC()
	kept := func(id string, read []string) {
		if err := env.relay.Blobs.Create(blobs.Meta{ID: id, Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana",
			Readers: []string{"dana"}, Read: read, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1",
				Media: "audio", Codec: "audio/opus", Started: started, Recording: started}}); err != nil {
			t.Fatal(err)
		}
	}
	unread, read := burstID(), burstID()
	kept(unread, nil)
	kept(read, []string{"dana"})
	// Told while away: no socket, no push service here, nothing reaches dana now.
	env.relay.TellBuffered(recorder.Buffered{Blob: unread, Conv: recorder.Conversation{Owner: "hen", Peer: "dana"},
		Talker: "hen.1", Media: "audio", Codec: "audio/opus", Started: started, Readers: []string{"dana"}})

	again := env.socket(t, dana)
	b := again.next(t, "buffered_talk").GetBufferedTalk()
	if b.BlobId != unread || b.Peer != "hen" || b.Talker != "hen.1" || b.Media != "audio" || b.StartedAt != started.UnixMilli() {
		t.Fatalf("the kept push told on connecting: %v", b)
	}
	// Read to its end already: not told again.
	for _, f := range again.backlog {
		if f.GetBufferedTalk() != nil {
			t.Fatalf("a push read to its end told again: %v", f)
		}
	}
	select {
	case f := <-again.frames:
		if f.GetBufferedTalk() != nil {
			t.Fatalf("a push read to its end told again: %v", f)
		}
	case <-time.After(300 * time.Millisecond):
	}
}

// The talker is told of a push kept for someone away (TalkKept), live and again when it connects, so its phone shows
// its own push as a bubble it can take back (2026-12-01, hen).
func TestTheTalkerIsToldItsPushWasKept(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana")
	hen, dana := env.phone(t, "hen"), env.phone(t, "dana")
	env.uploadKeys(t, hen, ecKey())
	env.uploadKeys(t, dana, ecKey())
	henSocket := env.socket(t, hen)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)

	started := time.Now().Add(-time.Minute).UTC()
	id := burstID()
	if err := env.relay.Blobs.Create(blobs.Meta{ID: id, Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana",
		Readers: []string{"dana"}, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1", Media: "video",
			Codec: "video/vp8", Started: started, Recording: started}}); err != nil {
		t.Fatal(err)
	}
	floor := burstID()
	henSocket.talk(t, floor, "dana", "")
	env.relay.TellBuffered(recorder.Buffered{Blob: id, Conv: recorder.Conversation{Owner: "hen", Peer: "dana"},
		Talker: "hen.1", Media: "video", Codec: "video/vp8", Started: started, Readers: []string{"dana"}})
	k := henSocket.next(t, "talk_kept").GetTalkKept()
	if k.BurstId != floor {
		t.Fatalf("TalkKept's burst: %v", k)
	}
	if k.BlobId != id || k.Peer != "dana" || k.Media != "video" || k.StartedAt != started.UnixMilli() {
		t.Fatalf("the talker's TalkKept: %v", k)
	}
	// A device that connects later is told too.
	env.closeSocket(t, henSocket, hen)
	again := env.socket(t, hen)
	if k := again.next(t, "talk_kept").GetTalkKept(); k.BlobId != id {
		t.Fatalf("TalkKept on connecting: %v", k)
	}
}

// The first packet reaches the recorder before the talker's phone asks for the floor, so the buffer starts without a
// burst id: the talker is told once the floor is held, with that burst (2026-12-01: 131 of 133 buffers had none).
func TestTheTalkerIsToldWithTheBurstOnceItHoldsTheFloor(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana")
	hen, dana := env.phone(t, "hen"), env.phone(t, "dana")
	env.uploadKeys(t, hen, ecKey())
	env.uploadKeys(t, dana, ecKey())
	henSocket := env.socket(t, hen)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)

	started := time.Now().UTC()
	id := burstID()
	if err := env.relay.Blobs.Create(blobs.Meta{ID: id, Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana",
		Readers: []string{"dana"}, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1", Media: "audio",
			Codec: "audio/opus", Started: started, Recording: started}}); err != nil {
		t.Fatal(err)
	}
	env.relay.TellBuffered(recorder.Buffered{Blob: id, Conv: recorder.Conversation{Owner: "hen", Peer: "dana"},
		Talker: "hen.1", Media: "audio", Codec: "audio/opus", Started: started, Readers: []string{"dana"}})
	time.Sleep(300 * time.Millisecond)
	burst := burstID()
	henSocket.write(t, &pb.Frame{Kind: &pb.Frame_TalkStart{TalkStart: &pb.TalkStart{BurstId: burst, Peer: "dana"}}})
	k := henSocket.next(t, "talk_kept").GetTalkKept()
	if k.BlobId != id || k.BurstId != burst {
		t.Fatalf("the talker's TalkKept once it held the floor: %v", k)
	}
	if m, _ := env.relay.Blobs.Get(id); m.Burst != burst {
		t.Fatalf("the buffer's burst: %q", m.Burst)
	}
}

// A floor still held by the push before (back to back) is not the next push's burst.
func TestAFloorNamingAnEarlierPushIsNotTheNextPushsBurst(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana")
	hen, dana := env.phone(t, "hen"), env.phone(t, "dana")
	env.uploadKeys(t, hen, ecKey())
	env.uploadKeys(t, dana, ecKey())
	henSocket := env.socket(t, hen)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)
	floor := burstID()
	henSocket.talk(t, floor, "dana", "")
	earlier := time.Now().Add(-time.Minute).UTC()
	now := time.Now().UTC()
	for id, at := range map[string]time.Time{burstID(): earlier} {
		if err := env.relay.Blobs.Create(blobs.Meta{ID: id, Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana", Burst: floor,
			Readers: []string{"dana"}, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1", Media: "audio", Started: at, Recording: at}}); err != nil {
			t.Fatal(err)
		}
	}
	id := burstID()
	if err := env.relay.Blobs.Create(blobs.Meta{ID: id, Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana",
		Readers: []string{"dana"}, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1", Media: "audio", Started: now, Recording: now}}); err != nil {
		t.Fatal(err)
	}
	if !env.relay.BurstTaken(recorder.Buffered{Blob: id, Conv: recorder.Conversation{Owner: "hen", Peer: "dana"}, Started: now}, floor) {
		t.Fatal("a floor naming a push a minute earlier was taken for this one's")
	}
}

// Back to back: the next push starts while the earlier one's floor is still held. Its buffer isn't given that burst;
// the talker is told with the new push's own floor once it comes.
func TestBackToBackPushesEachGetTheirOwnBurst(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana")
	hen, dana := env.phone(t, "hen"), env.phone(t, "dana")
	env.uploadKeys(t, hen, ecKey())
	env.uploadKeys(t, dana, ecKey())
	henSocket := env.socket(t, hen)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)
	first := burstID()
	henSocket.talk(t, first, "dana", "")
	earlier := time.Now().Add(-time.Minute).UTC()
	if err := env.relay.Blobs.Create(blobs.Meta{ID: burstID(), Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana", Burst: first,
		Readers: []string{"dana"}, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1", Media: "audio", Started: earlier, Recording: earlier}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	id := burstID()
	if err := env.relay.Blobs.Create(blobs.Meta{ID: id, Kind: blobs.TalkBuffer, Owner: "hen", Peer: "dana",
		Readers: []string{"dana"}, Track: &blobs.TrackInfo{Call: "room", Identity: "hen.1", Media: "audio", Started: now, Recording: now}}); err != nil {
		t.Fatal(err)
	}
	env.relay.TellBuffered(recorder.Buffered{Blob: id, Conv: recorder.Conversation{Owner: "hen", Peer: "dana"},
		Talker: "hen.1", Media: "audio", Codec: "audio/opus", Started: now, Readers: []string{"dana"}})
	time.Sleep(300 * time.Millisecond)
	if m, _ := env.relay.Blobs.Get(id); m.Burst != "" {
		t.Fatalf("the new push got the earlier floor's burst: %q", m.Burst)
	}
	// The first push lets go and the second takes the floor.
	henSocket.write(t, &pb.Frame{Kind: &pb.Frame_TalkEnd{TalkEnd: &pb.TalkEnd{BurstId: first}}})
	second := burstID()
	henSocket.talk(t, second, "dana", "")
	k := henSocket.next(t, "talk_kept").GetTalkKept()
	if k.BlobId != id || k.BurstId != second {
		t.Fatalf("TalkKept of the second push: %v", k)
	}
}
