package relay

import (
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
	if r.Blobs != nil {
		r.Blobs.SetBurst(b.Blob, burst)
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
			if !r.live(d, frame) && r.Push != nil {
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
