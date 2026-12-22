package main

import (
	"testing"
	"time"

	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

// watchArrival sets (on) or cancels p's arrival watch on peer or group ("" leaves one out) and answers the error code.
func (e *testEnv) watchArrival(t *testing.T, p *phone, peer, group string, on bool) string {
	t.Helper()
	vars := map[string]any{"on": on}
	if peer != "" {
		vars["p"] = peer
	}
	if group != "" {
		vars["g"] = group
	}
	r := e.graphql(t, p.client, `mutation($p: String, $g: String, $on: Boolean!) { watchArrival(peer: $p, group: $g, on: $on) }`, vars)
	if len(r.Errors) > 0 {
		if code := errorCode(r); code != "" {
			return code
		}
		return "ERROR"
	}
	if string(r.Data["watchArrival"]) != "true" {
		t.Fatalf("watchArrival: %s", r.Data["watchArrival"])
	}
	return ""
}

// arrived is the next ARRIVED envelope, acknowledging what comes before it.
func (s *socket) arrived(t *testing.T) *pb.Envelope {
	t.Helper()
	return s.envelopeOf(t, pb.Envelope_ARRIVED)
}

// noArrived checks that no ARRIVED envelope comes for a moment (other frames are kept).
func (s *socket) noArrived(t *testing.T) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	for drained := false; !drained; {
		select {
		case f, ok := <-s.frames:
			if !ok {
				drained = true
				break
			}
			s.backlog = append(s.backlog, f)
		default:
			drained = true
		}
	}
	for _, f := range s.backlog {
		if e := f.GetEnvelope(); e != nil && e.Type == pb.Envelope_ARRIVED {
			t.Fatalf("an ARRIVED came: %v", e)
		}
	}
}

// takeAll acknowledges every envelope the socket has or gets for a moment.
func (s *socket) takeAll(t *testing.T) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	for {
		var ids []string
		for drained := false; !drained; {
			select {
			case f, ok := <-s.frames:
				if !ok {
					drained = true
					break
				}
				s.backlog = append(s.backlog, f)
			default:
				drained = true
			}
		}
		kept := s.backlog[:0]
		for _, f := range s.backlog {
			if e := f.GetEnvelope(); e != nil {
				ids = append(ids, e.Id)
				continue
			}
			kept = append(kept, f)
		}
		s.backlog = kept
		if len(ids) == 0 {
			return
		}
		s.ack(t, ids...)
		time.Sleep(100 * time.Millisecond)
	}
}

// "Tell me when" › It arrives on the server (2026-12-17): the asking phone is told once, with an ARRIVED envelope
// and a message push, when the contact's phone has taken its user's messages; at once when it has already; never
// for a cancelled watch, and only the asking phone.
func TestAnArrivalWatchTellsTheAskingPhoneOnce(t *testing.T) {
	env, fcm := newPushEnv(t)
	henPhone, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	env.registerPush(t, henPhone, "hen-token", true)
	henSocket.takeAll(t)
	tabletSocket.takeAll(t)
	danaSocket.takeAll(t)

	// Who may be watched: what a Send may reach.
	env.addUsers(t, "eve")
	env.uploadKeys(t, env.phone(t, "eve"), ecKey())
	for _, c := range []struct{ peer, group, code string }{
		{"eve", "", "NOT_PAIRED"}, {"nobody", "", "UNKNOWN_USER"}, {"", "0123456789abcdef0123456789abcdef", "NOT_MEMBER"},
		{"", "", "ERROR"}, {"dana", "0123456789abcdef0123456789abcdef", "ERROR"}, {"hen", "", "ERROR"},
	} {
		if code := env.watchArrival(t, henPhone, c.peer, c.group, true); code != c.code {
			t.Fatalf("watching %q %q: %s, want %s", c.peer, c.group, code, c.code)
		}
	}

	// Nothing of hen's waits for dana, but nothing was sent since either: hen's phone took dana's pair request, not
	// the other way, so the watch waits for the next message.
	if code := env.watchArrival(t, henPhone, "dana", "", true); code != "" {
		t.Fatal(code)
	}
	henSocket.noArrived(t)

	// Dana's phone is away; hen sends, hen's phone dozes off. When dana's phone comes and takes it, hen's phone is
	// pushed (message), and the ARRIVED waits in its queue.
	env.closeSocket(t, danaSocket, danaPhone)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	env.closeSocket(t, henSocket, henPhone)
	time.Sleep(pushWindow + 50*time.Millisecond)
	for len(fcm.messages) > 0 {
		<-fcm.messages
	}
	tabletSocket.takeAll(t) // hen's own tablet taking hen's message is no arrival
	fcm.none(t, 100*time.Millisecond)
	danaSocket = env.socket(t, danaPhone)
	danaSocket.takeAll(t)
	if m := fcm.next(t); m.Token != "hen-token" || m.Data["kind"] != "message" || m.Android.Priority != "HIGH" {
		t.Fatalf("hen's push: %+v", m)
	}
	henSocket = env.socket(t, henPhone)
	if e := henSocket.arrived(t); e.SenderUser != "dana" || e.Group != "" || len(e.Ciphertext) != 0 ||
		e.RecipientDevice != uint32(henPhone.number) {
		t.Fatalf("the ARRIVED: %v", e)
	}
	tabletSocket.noArrived(t)

	// One time: the next message taken tells nothing.
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	danaSocket.takeAll(t)
	henSocket.noArrived(t)

	// Already taken: told at once.
	if code := env.watchArrival(t, henPhone, "dana", "", true); code != "" {
		t.Fatal(code)
	}
	henSocket.arrived(t)

	// Cancelled: nothing.
	env.closeSocket(t, danaSocket, danaPhone)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	env.watchArrival(t, henPhone, "dana", "", true)
	if code := env.watchArrival(t, henPhone, "dana", "", false); code != "" {
		t.Fatal(code)
	}
	danaSocket = env.socket(t, danaPhone)
	danaSocket.takeAll(t)
	henSocket.noArrived(t)

	// A message sent after the watch is set is waited for too: dana takes the first, not yet the second.
	env.closeSocket(t, danaSocket, danaPhone)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	env.watchArrival(t, henPhone, "dana", "", true)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	danaSocket = env.socket(t, danaPhone)
	first := danaSocket.envelope(t)
	danaSocket.ack(t, first.Id)
	henSocket.noArrived(t)
	danaSocket.takeAll(t)
	henSocket.arrived(t)

	// Blocked meanwhile: dropped without a word.
	env.closeSocket(t, danaSocket, danaPhone)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	env.watchArrival(t, henPhone, "dana", "", true)
	if _, code := env.mutate(t, danaPhone, "block", "hen"); code != "" {
		t.Fatal(code)
	}
	danaSocket = env.socket(t, danaPhone)
	danaSocket.takeAll(t)
	henSocket.noArrived(t)
	if w, _ := env.store.Watches(dev(henPhone)); len(w) != 0 {
		t.Fatalf("watches kept after the block: %+v", w)
	}
	if code := env.watchArrival(t, henPhone, "dana", "", true); code != "BLOCKED" {
		t.Fatalf("watching someone who blocked: %s", code)
	}
}

// "Tell me when" goes on working at a low battery, both ways (2026-12-22, hen): the asking phone is woken by the news
// though it saves its battery, and one that saves it is woken for the message that is waited for.
func TestAnArrivalReachesAPhoneSavingBattery(t *testing.T) {
	env, fcm := newPushEnv(t)
	henPhone, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	env.registerPush(t, henPhone, "hen-token", true)
	env.registerPush(t, danaPhone, "dana-token", true)
	henSocket.takeAll(t)
	tabletSocket.takeAll(t)
	danaSocket.takeAll(t)
	henSocket.savingBattery(t, true, false)
	danaSocket.savingBattery(t, true, false)
	henSocket.saversAre(t, "dana")
	env.closeSocket(t, danaSocket, danaPhone)

	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	if m := fcm.next(t); m.Token != "dana-token" || m.Data["kind"] != "message" {
		t.Fatalf("dana's push: %+v", m)
	}
	if code := env.watchArrival(t, henPhone, "dana", "", true); code != "" {
		t.Fatal(code)
	}
	env.closeSocket(t, henSocket, henPhone)
	danaSocket = env.socket(t, danaPhone)
	danaSocket.takeAll(t)
	if m := fcm.next(t); m.Token != "hen-token" || m.Data["kind"] != "message" || m.Android.Priority != "HIGH" {
		t.Fatalf("hen's push: %+v", m)
	}
	env.socket(t, henPhone).arrived(t)
}

// An envelope that leaves the queue without being taken (expired, its device revoked) never arrived: the watch
// waits, and a new device of the contact that never got it doesn't count either.
func TestExpiryAndRevocationAreNoArrival(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana")
	henPhone, danaPhone := env.phone(t, "hen"), env.phone(t, "dana")
	danaIdentity := ecKey()
	env.uploadKeys(t, henPhone, ecKey())
	env.uploadKeys(t, danaPhone, danaIdentity)
	henSocket, danaSocket := env.socket(t, henPhone), env.socket(t, danaPhone)
	env.pair(t, henPhone, []store.Device{dev(henPhone)}, danaPhone, danaSocket)
	henSocket.takeAll(t)
	danaSocket.takeAll(t)
	env.closeSocket(t, danaSocket, danaPhone)

	// Expired.
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone))
	env.watchArrival(t, henPhone, "dana", "", true)
	// The sweep's expiry, as if queue_days had passed (moving the clock would expire the test's certificates too).
	if _, err := env.store.Expire(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if w, _ := env.store.Watches(dev(henPhone)); len(w) != 0 {
		t.Fatalf("watches after the sweep: %+v", w)
	}
	env.watchArrival(t, henPhone, "dana", "", true)
	danaSocket = env.socket(t, danaPhone)
	danaSocket.takeAll(t)
	henSocket.noArrived(t)
	env.closeSocket(t, danaSocket, danaPhone)

	// Revoked with the message waiting; dana's new phone never got it.
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone))
	var data struct{ RevokeDevice adminDevice }
	if err := adminQuery(env.adminConfig, `mutation($s: String!) { revokeDevice(serial: $s) { serial } }`,
		map[string]any{"s": danaPhone.serial}, &data); err != nil {
		t.Fatal(err)
	}
	danaNew := env.phone(t, "dana")
	env.uploadKeys(t, danaNew, danaIdentity)
	newSocket := env.socket(t, danaNew)
	if code := env.watchArrival(t, henPhone, "dana", "", true); code != "" {
		t.Fatal(code)
	}
	newSocket.takeAll(t)
	henSocket.noArrived(t)

	// The next message the new phone takes does arrive.
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaNew))
	newSocket.takeAll(t)
	henSocket.arrived(t)

	// A removed asker's watches go with it.
	env.watchArrival(t, henPhone, "dana", "", true)
	env.closeSocket(t, newSocket, danaNew)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaNew))
	env.watchArrival(t, henPhone, "dana", "", true)
	var removed struct{ RemoveUser struct{ RevokedDevices int } }
	if err := adminQuery(env.adminConfig, `mutation { removeUser(name: "hen") { revokedDevices } }`, nil, &removed); err != nil {
		t.Fatal(err)
	}
	if w, _ := env.store.Watches(dev(henPhone)); len(w) != 0 {
		t.Fatalf("a removed user's watches: %+v", w)
	}
}

// A group's watch is told once, when the last other member has taken the asker's group messages.
func TestAGroupArrivalWatchWaitsForEveryMember(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen", "dana", "noa", "eli")
	hen, dana, noa, eli := env.phone(t, "hen"), env.phone(t, "dana"), env.phone(t, "noa"), env.phone(t, "eli")
	for _, p := range []*phone{hen, dana, noa, eli} {
		env.uploadKeys(t, p, ecKey())
	}
	henSocket, danaSocket, noaSocket := env.socket(t, hen), env.socket(t, dana), env.socket(t, noa)
	env.pair(t, dana, []store.Device{dev(dana)}, hen, henSocket)
	env.pair(t, noa, []store.Device{dev(noa)}, hen, henSocket)
	g := env.createGroup(t, hen)
	for _, p := range []*phone{dana, noa} {
		env.groupOp(t, hen, "inviteToGroup", g.ID, p.user)
		env.groupOp(t, p, "acceptGroupInvite", g.ID, "")
	}
	for _, s := range []*socket{henSocket, danaSocket, noaSocket} {
		s.takeAll(t)
	}
	if code := env.watchArrival(t, eli, "", g.ID, true); code != "NOT_MEMBER" {
		t.Fatalf("a non-member's watch: %s", code)
	}

	if r := henSocket.groupSend(t, g.ID, map[string][]*phone{"dana": {dana}, "noa": {noa}}); r.Status != pb.SendResult_ACCEPTED {
		t.Fatalf("group send: %v", r)
	}
	if code := env.watchArrival(t, hen, "", g.ID, true); code != "" {
		t.Fatal(code)
	}
	danaSocket.envelopeOf(t, pb.Envelope_SENDER_KEY_MESSAGE)
	henSocket.noArrived(t)
	noaSocket.envelopeOf(t, pb.Envelope_SENDER_KEY_MESSAGE)
	if e := henSocket.arrived(t); e.Group != g.ID || e.SenderUser != "" {
		t.Fatalf("the group's ARRIVED: %v", e)
	}
	henSocket.noArrived(t)

	// Hen's one-to-one messages to dana aren't the group's: they don't hold its watch back, nor answer it.
	henSocket.send(t, pb.Envelope_MESSAGE, "", dev(dana))
	if code := env.watchArrival(t, hen, "", g.ID, true); code != "" {
		t.Fatal(code)
	}
	henSocket.arrived(t)

	// A deleted group's watches go with it.
	henSocket.groupSend(t, g.ID, map[string][]*phone{"dana": {dana}, "noa": {noa}})
	env.watchArrival(t, hen, "", g.ID, true)
	if _, code := env.groupOp(t, hen, "deleteGroup", g.ID, ""); code != "" {
		t.Fatal(code)
	}
	if w, _ := env.store.Watches(dev(hen)); len(w) != 0 {
		t.Fatalf("a deleted group's watches: %+v", w)
	}
}
