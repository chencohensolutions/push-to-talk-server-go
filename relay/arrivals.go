package relay

import (
	"errors"
	"fmt"
	"log"
	"slices"

	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/push"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// Arrival watches (2026-12-17, hen: "why bother danas phone? can't tge server handle this?"; docs/messaging.md,
// "Arrival watches"): "Tell me when" › It arrives asks the server, not the other phone. A device sets a watch on a
// contact or a group (watchArrival); the server tells it once, with an ARRIVED envelope and a message push, when the
// other side has taken its user's messages:
//
//   - one to one: some device of the contact acknowledged the newest envelope the asker's user queued for the contact
//     (any of its devices: a delivered receipt comes from the first phone that has it);
//   - a group: that holds for every other member, for the group's envelopes (SENDER_KEY_MESSAGE with the group).
//
// Only an Ack counts (store.Ack marks the newest envelope taken): one that expires or whose device is revoked never
// arrived, so a watch on it waits, and goes with the sweep. Nothing sent yet: it waits for the next one.

// maxWatchesPerDevice bounds one device's watches (a phone has at most one per chat).
const maxWatchesPerDevice = 500

// NotMember: a group the caller isn't a member of, or that doesn't exist.
const NotMember Refusal = "NOT_MEMBER"

// WatchArrival sets (on) or cancels device d's watch on peer or group, one of the two. Setting checks what a Send
// checks (UNKNOWN_USER, BLOCKED, NOT_PAIRED; NOT_MEMBER for a group) and answers at once when the messages have
// arrived already. Setting again renews it; cancelling one that isn't there does nothing.
func (r *Relay) WatchArrival(d store.Device, peer, group string, on bool) error {
	if (peer == "") == (group == "") {
		return fmt.Errorf("name a peer or a group, one of the two")
	}
	w := store.Watch{Asker: d, Peer: peer, Group: group, CreatedAt: r.Now().UnixMilli()}
	if !on {
		_, err := r.Store.TakeWatch(w)
		return err
	}
	if peer == d.User {
		return fmt.Errorf("a watch is on another user")
	}
	if err := r.mayWatch(w); err != nil {
		return err
	}
	if err := r.Store.SetWatch(w, maxWatchesPerDevice); err != nil {
		return err
	}
	r.lookAt(w)
	return nil
}

// mayWatch is nil when w's asker may still watch its target: what a Send to it needs.
func (r *Relay) mayWatch(w store.Watch) error {
	asker := w.Asker.User
	if w.Group != "" {
		if r.Groups == nil {
			return NotMember
		}
		if g, ok := r.Groups.Get(w.Group); !ok || !g.Member(asker) {
			return NotMember
		}
		return nil
	}
	if r.Users.Find(w.Peer) == nil {
		return UnknownUser
	}
	if r.Book.Blocked(asker, w.Peer) {
		return Blocked
	}
	if !r.Book.Paired(asker, w.Peer) && !r.ShareGroupOrInvite(asker, w.Peer) {
		return NotPaired
	}
	return nil
}

// arrivalsTaken looks at the watches an Ack by a device of user may have answered: those of each sender whose newest
// envelope it took.
func (r *Relay) arrivalsTaken(user string, taken []store.Taken) {
	seen := map[store.Taken]bool{}
	for _, t := range taken {
		if seen[t] {
			continue
		}
		seen[t] = true
		watches, err := r.Store.WatchesFor(t.Sender, user, t.Conv)
		if err != nil {
			log.Printf("Arrival watches of %s: %v", t.Sender, err)
			continue
		}
		for _, w := range watches {
			r.lookAt(w)
		}
	}
}

// lookAt tells w when its messages arrived; a watch its asker may no longer have (blocked, unpaired, out of the group,
// the group or the user gone) is dropped without a word.
func (r *Relay) lookAt(w store.Watch) {
	if err := r.mayWatch(w); err != nil {
		if _, err := r.Store.TakeWatch(w); err != nil {
			log.Printf("Dropping an arrival watch of device %d of %s: %v", w.Asker.Number, w.Asker.User, err)
		}
		return
	}
	targets := []string{w.Peer}
	conv := ""
	if w.Group != "" {
		g, _ := r.Groups.Get(w.Group)
		targets = slices.DeleteFunc(slices.Clone(g.Members), func(u string) bool { return u == w.Asker.User || r.Users.Find(u) == nil })
		conv = w.Group
	}
	for _, user := range targets {
		ok, err := r.arrived(w.Asker.User, user, conv)
		if err != nil {
			log.Printf("Arrival watch of device %d of %s: %v", w.Asker.Number, w.Asker.User, err)
			return
		}
		if !ok {
			return
		}
	}
	r.tellArrived(w)
}

// arrived says whether user has taken what sender's devices sent it in conv: an enrolled device of user acknowledged
// the newest envelope of sender's queued for any of user's devices. False when nothing was queued.
func (r *Relay) arrived(sender, user, conv string) (bool, error) {
	rows, err := r.Store.Arrivals(user, sender, conv)
	if err != nil {
		return false, err
	}
	enrolled := r.EnrolledDevices(user)
	rows = slices.DeleteFunc(rows, func(a store.Arrival) bool { return !slices.Contains(enrolled, a.Device) })
	var newest int64
	for _, a := range rows {
		newest = max(newest, a.At)
	}
	return slices.ContainsFunc(rows, func(a store.Arrival) bool { return a.Taken && a.At == newest }), nil
}

// tellArrived tells w's device, once: an ARRIVED envelope in its queue (the frame now when it is connected, else when
// it connects) and a message push, which wakes a dozing phone at once.
func (r *Relay) tellArrived(w store.Watch) {
	if took, err := r.Store.TakeWatch(w); err != nil || !took {
		if err != nil {
			log.Printf("Telling an arrival watch of device %d of %s: %v", w.Asker.Number, w.Asker.User, err)
		}
		return
	}
	now := r.Now()
	e := &pb.Envelope{Id: newID(), SenderUser: w.Peer, RecipientUser: w.Asker.User, RecipientDevice: uint32(w.Asker.Number),
		Type: pb.Envelope_ARRIVED, Group: w.Group, ServerTimestamp: now.UnixMilli()}
	frame, err := marshalFrame(e)
	if err == nil {
		err = r.Store.Enqueue([]store.Queued{{To: w.Asker, ID: e.Id, Envelope: frame}},
			store.Limits{Envelopes: maxQueuedEnvelopes, Bytes: maxQueuedBytes}, now)
	}
	if err != nil {
		log.Printf("ARRIVED for device %d of %s: %v", w.Asker.Number, w.Asker.User, err)
		return
	}
	log.Printf("Arrival watch of device %d of %s on %s%s told", w.Asker.Number, w.Asker.User, w.Peer, w.Group)
	r.wake(w.Asker)
	r.pushQueued(w.Asker, push.Message)
}

// GroupDeleted drops the watches on a deleted group and what was kept of its envelopes' arrivals.
func (r *Relay) GroupDeleted(group string) {
	if err := r.Store.ForgetGroup(group); err != nil {
		log.Printf("Forgetting the arrivals of group %s: %v", group, err)
	}
}

// IsTooManyWatches says whether err is WatchArrival's refusal of one watch too many.
func IsTooManyWatches(err error) bool { return errors.Is(err, store.ErrTooManyWatches) }
