package relay

import (
	"time"

	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/push"
	"github.com/chencohensolutions/push-to-talk-server-go/recorder"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// TellBuffered tells the readers of a push the recorder kept (docs/messaging.md, "Talk buffer"): each of their active
// devices gets a BufferedTalk frame on /ws, or a talk push when it has none. Members who left the group, or block the
// talker, are not told. A device away now is told again when it connects (TellUnread).
func (r *Relay) TellBuffered(b recorder.Buffered) {
	burst := r.burstOf(b.Conv.Owner, b.Conv.Peer, b.Conv.Group)
	if burst != "" && r.BurstTaken(b, burst) {
		// The floor of the push before, still being let go: not this push's.
		burst = ""
	}
	if r.Blobs != nil {
		r.Blobs.SetBurst(b.Blob, burst)
	}
	if burst == "" {
		// The first packet reaches the recorder before the talker's phone asks for the floor (it unmutes in the room
		// first, 2026-12-01: 131 of 133 buffers had no burst id): the talker is told once the floor is known.
		go r.tellTalkerWhenBurstKnown(b)
	} else {
		r.tellTalker(b.Blob, b.Conv.Owner, b.Conv.Peer, b.Conv.Group, b.Media, b.Started.UnixMilli(), burst)
	}
	for _, user := range b.Readers {
		if !r.mayReadBuffer(user, b.Conv.Owner, b.Conv.Group) {
			continue
		}
		active, err := r.ActiveDevices(user)
		if err != nil {
			continue
		}
		frame := bufferedFrame(b.Blob, b.Talker, b.Conv.Owner, b.Conv.Group, b.Media, b.Codec, b.Started.UnixMilli(), burst)
		for n := range active {
			d := store.Device{User: user, Number: n}
			if !r.live(d, frame) && r.Push != nil && !r.Saving(d) {
				r.Push.Urgent(d, push.Talk)
			}
		}
	}
}

// TellUnread sends device d a BufferedTalk for each push kept for its user that the user hasn't read to its end
// (2026-11-30: a phone away when a push was kept, its app stopped or asleep, connected later and was never told, so
// the push never showed). It runs as d connects; a reader that already has a push ignores it again.
func (r *Relay) TellUnread(d store.Device) {
	if r.Blobs == nil {
		return
	}
	// The pushes this user said that are still kept: the sender's bubble needs to know of them (TalkKept).
	for _, m := range r.Blobs.TalkBuffersOf(d.User) {
		if m.Track != nil {
			r.live(d, talkKeptFrame(m.ID, m.Burst, m.Peer, m.Group, m.Track.Media, m.Track.Started.UnixMilli()))
		}
	}
	for _, m := range r.Blobs.UnreadTalkBuffers(d.User) {
		if !r.mayReadBuffer(d.User, m.Owner, m.Group) {
			continue
		}
		frame := bufferedFrame(m.ID, m.Track.Identity, m.Owner, m.Group, m.Track.Media, m.Track.Codec, m.Track.Started.UnixMilli(), m.Burst)
		if !r.live(d, frame) {
			return
		}
	}
}

// mayReadBuffer: user is still told of talker's push (still a member of group; not blocking talker).
func (r *Relay) mayReadBuffer(user, talker, group string) bool {
	if group != "" {
		g, ok := r.Groups.Get(group)
		if !ok || !g.Member(user) {
			return false
		}
	}
	return r.Book == nil || !r.Book.Blocked(user, talker)
}

// bufferedFrame is the BufferedTalk frame of a kept push, from a reader's side (peer: the talker, in a one-to-one chat).
func bufferedFrame(blob, talker, owner, group, media, codec string, started int64, burst string) *pb.Frame {
	peer := ""
	if group == "" {
		peer = owner
	}
	return &pb.Frame{Kind: &pb.Frame_BufferedTalk{BufferedTalk: &pb.BufferedTalk{BlobId: blob, Talker: talker,
		Peer: peer, Group: group, Media: media, Codec: codec, StartedAt: started, BurstId: burst}}}
}

// burstOf is the burst talker holds now in the conversation with peer or group, or "".
func (r *Relay) burstOf(talker, peer, group string) string {
	key := floorKey(talker, peer, group) + ">" + talker
	r.talkMu.Lock()
	defer r.talkMu.Unlock()
	if b := r.floors[key]; b != nil {
		return b.id
	}
	return ""
}

// tellTalker tells the talker's active devices that their push was kept for someone away (TalkKept, live only: a
// device that connects later is told in TellUnread). The phone shows its own push as a bubble and can take it back.
func (r *Relay) tellTalker(blob, talker, peer, group, media string, started int64, burst string) {
	active, err := r.ActiveDevices(talker)
	if err != nil {
		return
	}
	frame := talkKeptFrame(blob, burst, peer, group, media, started)
	for n := range active {
		r.live(store.Device{User: talker, Number: n}, frame)
	}
}

// talkKeptFrame is the TalkKept frame of a kept push, from the talker's side (peer: the other user, in a one-to-one chat).
func talkKeptFrame(blob, burst, peer, group, media string, started int64) *pb.Frame {
	return &pb.Frame{Kind: &pb.Frame_TalkKept{TalkKept: &pb.TalkKept{BlobId: blob, BurstId: burst, Peer: peer, Group: group,
		Media: media, StartedAt: started}}}
}

// burstWait is how long the talker's floor is waited for, after its push began, to name the push's burst.
const burstWait = 6 * time.Second

// tellTalkerWhenBurstKnown waits for the talker to hold the floor (TalkStart comes after the first packet), notes the
// burst in the buffer's meta (a later TellUnread carries it) and tells the talker. Without a floor in time, the talker
// isn't told: its phone can't match the push to its message.
func (r *Relay) tellTalkerWhenBurstKnown(b recorder.Buffered) {
	deadline := time.Now().Add(burstWait)
	for time.Now().Before(deadline) {
		if burst := r.burstOf(b.Conv.Owner, b.Conv.Peer, b.Conv.Group); burst != "" && !r.BurstTaken(b, burst) {
			if r.Blobs != nil {
				r.Blobs.SetBurst(b.Blob, burst)
			}
			r.tellTalker(b.Blob, b.Conv.Owner, b.Conv.Peer, b.Conv.Group, b.Media, b.Started.UnixMilli(), burst)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// BurstTaken: burst already names an earlier push of the talker's (a buffer begun more than 3 s from b's), so it is the
// floor of that push still being let go, not b's: a push of two media (audio and video) shares its burst.
func (r *Relay) BurstTaken(b recorder.Buffered, burst string) bool {
	if r.Blobs == nil {
		return false
	}
	for _, m := range r.Blobs.TalkBuffersOf(b.Conv.Owner) {
		if m.ID != b.Blob && m.Burst == burst && m.Track != nil {
			d := m.Track.Started.Sub(b.Started)
			if d < -3*time.Second || d > 3*time.Second {
				return true
			}
		}
	}
	return false
}
