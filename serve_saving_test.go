package main

import (
	"slices"
	"testing"
	"time"

	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

func (s *socket) savingBattery(t *testing.T, saving, connect bool) {
	t.Helper()
	s.write(t, &pb.Frame{Kind: &pb.Frame_SavingBattery{SavingBattery: &pb.SavingBattery{Saving: saving, Connect: connect}}})
}

// saversAre waits for a list of who saves battery that is exactly want ("user" or "user+connect").
func (s *socket) saversAre(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	timeout := time.After(5 * time.Second)
	for {
		select {
		case list := <-s.savers:
			got = nil
			for _, u := range list.Users {
				name := u.User
				if u.Connect {
					name += "+connect"
				}
				got = append(got, name)
			}
			if slices.Equal(got, want) {
				return
			}
		case <-timeout:
			t.Fatalf("savers %v, want %v", got, want)
		}
	}
}

// A phone that saves its battery says so once; the server keeps it while the phone is away, tells its contacts, and
// wakes it only for messages and calls, unless the sender asks to (2026-12-22, hen).
func TestAPhoneSavingBatteryIsLeftAsleep(t *testing.T) {
	env, fcm := newPushEnv(t)
	henPhone, henTablet, danaPhone, henSocket, _, danaSocket := pushedPair(t, env)
	env.registerPush(t, danaPhone, "dana-token", true)
	env.addUser(t, "eve")
	evePhone := env.phone(t, "eve")
	env.uploadKeys(t, evePhone, ecKey())
	eveSocket := env.socket(t, evePhone)
	eveSocket.saversAre(t)

	danaSocket.savingBattery(t, true, true)
	henSocket.saversAre(t, "dana+connect")
	env.closeSocket(t, danaSocket, danaPhone)

	dana := dev(danaPhone)
	for _, kind := range []pb.PushKind{pb.PushKind_PUSH_SYNC, pb.PushKind_PUSH_WARM, pb.PushKind_PUSH_MEDIA} {
		if r := henSocket.sendKind(t, kind, dana, dev(henTablet)); r.Status != pb.SendResult_ACCEPTED {
			t.Fatalf("%v: %v", kind, r)
		}
	}
	henSocket.talk(t, "0123456789abcdef0123456789abcde1", "dana", "")
	fcm.none(t, 2*pushWindow)
	if n := env.relay.Push.AppUpdate(); n != 0 {
		t.Fatalf("the app update went to %d devices", n)
	}
	for _, c := range []struct {
		kind pb.PushKind
		want string
	}{{pb.PushKind_PUSH_TALK, "message"}, {pb.PushKind_PUSH_MESSAGE, "message"}, {pb.PushKind_PUSH_CALL, "call"}} {
		henSocket.sendKind(t, c.kind, dana, dev(henTablet))
		if m := fcm.next(t); m.Data["kind"] != c.want {
			t.Fatalf("%v pushed %q, want %q", c.kind, m.Data["kind"], c.want)
		}
		time.Sleep(pushWindow + 50*time.Millisecond)
	}
	// Connect anyway, or urgent.
	force := &pb.Send{ClientId: "force", PushKind: pb.PushKind_PUSH_WARM, WakeSaving: true}
	for _, d := range []store.Device{dana, dev(henTablet)} {
		force.Envelopes = append(force.Envelopes, &pb.Envelope{RecipientUser: d.User, RecipientDevice: uint32(d.Number),
			Type: pb.Envelope_MESSAGE, Ciphertext: []byte("ciphertext")})
	}
	henSocket.write(t, &pb.Frame{Kind: &pb.Frame_Send{Send: force}})
	if m := fcm.next(t); m.Data["kind"] != "warm" {
		t.Fatalf("Connect anyway pushed %q", m.Data["kind"])
	}

	// Told on connecting, and everything skipped is still there.
	henSocket = env.socket(t, henPhone)
	henSocket.saversAre(t, "dana+connect")
	danaSocket = env.socket(t, danaPhone)
	if n := len(danaSocket.backlog); n < 6 {
		t.Fatalf("dana got %d frames of what waited", n)
	}
	danaSocket.savingBattery(t, false, false)
	henSocket.saversAre(t)
	select {
	case list := <-eveSocket.savers:
		t.Fatalf("eve, no contact of dana, was told %v", list)
	default:
	}
}

// A device's word is kept over a restart, stands for a day, and one of two devices saving leaves the user reachable.
func TestSavingBatteryLastsADay(t *testing.T) {
	env := newTestEnv(t)
	henPhone, _, _, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	danaSocket.saversAre(t)
	henSocket.savingBattery(t, true, false)
	danaSocket.saversAre(t) // told again, and the tablet still plays a push
	tabletSocket.savingBattery(t, true, false)
	danaSocket.saversAre(t, "hen")

	// Read again as a restarted server does.
	kept, err := env.relay.Store.Savings()
	if err != nil || len(kept) != 2 {
		t.Fatalf("kept: %v %v", kept, err)
	}
	later := time.Now().Add(25 * time.Hour)
	env.relay.Now = func() time.Time { return later }
	if env.relay.Saving(dev(henPhone)) {
		t.Fatal("still saving after a day")
	}
	env.relay.Sweep()
	danaSocket.saversAre(t)
	if kept, _ = env.relay.Store.Savings(); len(kept) != 0 {
		t.Fatalf("kept after the sweep: %v", kept)
	}
}

// Members of a group who aren't contacts are told too, and a blocked one isn't.
func TestAGroupIsToldWhoSavesBattery(t *testing.T) {
	env := newTestEnv(t)
	henPhone, _, danaPhone, _, _, danaSocket := pushedPair(t, env)
	env.addUser(t, "noa")
	noaPhone := env.phone(t, "noa")
	env.uploadKeys(t, noaPhone, ecKey())
	group := env.createGroup(t, henPhone).ID
	for _, p := range []*phone{danaPhone, noaPhone} {
		if _, code := env.groupOp(t, henPhone, "inviteToGroup", group, p.user); code != "" {
			t.Fatalf("inviting %s: %s", p.user, code)
		}
		if _, code := env.groupOp(t, p, "acceptGroupInvite", group, ""); code != "" {
			t.Fatalf("%s joining: %s", p.user, code)
		}
	}
	noaSocket := env.socket(t, noaPhone)
	noaSocket.saversAre(t)
	danaSocket.savingBattery(t, true, false)
	noaSocket.saversAre(t, "dana")
	if _, code := env.mutate(t, noaPhone, "block", "dana"); code != "" {
		t.Fatalf("block: %s", code)
	}
	env.socket(t, noaPhone).saversAre(t)
}
