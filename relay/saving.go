package relay

import (
	"context"
	"log"
	"slices"
	"strings"
	"time"

	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/push"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// Saving battery (docs/messaging.md; 2026-12-22, hen): a phone whose battery is low says so itself, and the server
// leaves out the wake-ups that can wait. What they were for stays queued for the device's next connection.

// savingTTL is how long a device's word stands without being said again (it says it on every connection): a phone that
// charged while its app was stopped isn't left out for long.
const savingTTL = 24 * time.Hour

// loadSaving reads what the devices said before the server restarted.
func (r *Relay) loadSaving() {
	all, err := r.Store.Savings()
	if err != nil {
		log.Printf("Reading the devices that save battery: %v", err)
	}
	for _, v := range all {
		r.saving[v.Device] = v
	}
}

// Saving says whether d is saving its battery now.
func (r *Relay) Saving(d store.Device) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.saving[d]
	return ok && r.Now().Sub(v.At) < savingTTL
}

// worth is the push of kind that d gets: while it saves battery only messages and calls wake it, and a talk burst as the
// message it is kept as. anyway: an urgent push, or its sender connects the phone all the same.
func (r *Relay) worth(d store.Device, kind push.Kind, anyway bool) push.Kind {
	if anyway || kind == push.None || kind == push.Message || kind == push.Call || !r.Saving(d) {
		return kind
	}
	if kind == push.Talk {
		return push.Message
	}
	return push.None
}

// setSaving notes what device d says of itself, and tells who may see it when that changed.
func (r *Relay) setSaving(d store.Device, said *pb.SavingBattery) {
	v := store.Saving{Device: d, Connect: said.GetConnect(), At: r.Now()}
	r.mu.Lock()
	before, was := r.saving[d]
	if said.GetSaving() {
		r.saving[d] = v
	} else {
		delete(r.saving, d)
	}
	r.mu.Unlock()
	var err error
	if said.GetSaving() {
		err = r.Store.SetSaving(v)
	} else if was {
		err = r.Store.StopSaving(d)
	}
	if err != nil {
		log.Printf("Keeping whether device %d of %s saves battery: %v", d.Number, d.User, err)
	}
	if was != said.GetSaving() || was && before.Connect != v.Connect {
		go r.announceSaving(d.User)
	}
}

// forgetSaving drops what d said (every device of d.User when d.Number is 0): it was revoked.
func (r *Relay) forgetSaving(d store.Device) {
	r.mu.Lock()
	for k := range r.saving {
		if k.User == d.User && (d.Number == 0 || k.Number == d.Number) {
			delete(r.saving, k)
		}
	}
	r.mu.Unlock()
	if err := r.Store.StopSaving(d); err != nil {
		log.Printf("Forgetting the battery saving of device %d of %s: %v", d.Number, d.User, err)
	}
}

// expireSaving drops the words that no longer stand.
func (r *Relay) expireSaving() {
	r.mu.Lock()
	var old []store.Device
	for d, v := range r.saving {
		if r.Now().Sub(v.At) >= savingTTL {
			old = append(old, d)
		}
	}
	r.mu.Unlock()
	for _, d := range old {
		r.forgetSaving(d)
		go r.announceSaving(d.User)
	}
}

// maySeeSaving says whether viewer is told that user saves battery: who may push to them, a contact or a member of a
// group with them, neither blocked. Hiding when one is online doesn't hide it: a push must be known to wait.
func (r *Relay) maySeeSaving(viewer, user string) bool {
	return viewer != user && !r.Book.Blocked(viewer, user) && (r.Book.Paired(viewer, user) || r.ShareGroup(viewer, user))
}

// savers is every user viewer may see all of whose active devices save battery: one that doesn't still plays a push.
func (r *Relay) savers(viewer string) *pb.Frame {
	r.mu.Lock()
	users := map[string]bool{}
	for d, v := range r.saving {
		if r.Now().Sub(v.At) < savingTTL {
			users[d.User] = users[d.User] || v.Connect
		}
	}
	r.mu.Unlock()
	out := &pb.Savers{}
	for user, connect := range users {
		if !r.maySeeSaving(viewer, user) {
			continue
		}
		active, err := r.ActiveDevices(user)
		if err != nil {
			continue
		}
		all := len(active) > 0
		for n := range active {
			all = all && r.Saving(store.Device{User: user, Number: n})
		}
		if all {
			out.Users = append(out.Users, &pb.Saver{User: user, Connect: connect})
		}
	}
	slices.SortFunc(out.Users, func(a, b *pb.Saver) int { return strings.Compare(a.User, b.User) })
	return &pb.Frame{Kind: &pb.Frame_Savers{Savers: out}}
}

// announceSaving sends the list again to the connected devices that may see user.
func (r *Relay) announceSaving(user string) {
	r.mu.Lock()
	var conns []*conn
	for _, c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		if r.maySeeSaving(c.device.User, user) {
			r.tellSavers(c)
		}
	}
}

// tellSavers sends c the list as it is now; one at a time for each connection, so an older list never comes last.
func (r *Relay) tellSavers(c *conn) {
	c.savers.Lock()
	defer c.savers.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	c.send(ctx, r.savers(c.device.User))
}
