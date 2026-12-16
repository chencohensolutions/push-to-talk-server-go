package livekit

import (
	"testing"

	lkp "github.com/livekit/protocol/livekit"
	"google.golang.org/protobuf/proto"
)

// The relay LiveKit names ("turns:<TURNDomain>:443") becomes TURN over TCP at the address the phone reached the
// server at; other servers, and messages without ICE servers, are left alone.
func TestRewriteICE(t *testing.T) {
	join, _ := proto.Marshal(&lkp.SignalResponse{Message: &lkp.SignalResponse_Join{Join: &lkp.JoinResponse{
		IceServers: []*lkp.ICEServer{
			{Urls: []string{"turns:" + TURNDomain + ":443?transport=tcp"}, Username: "u", Credential: "c"},
			{Urls: []string{"stun:stun.example:3478"}},
		}}}})
	var got lkp.SignalResponse
	if err := proto.Unmarshal(RewriteICE(join, "203.0.113.7:443"), &got); err != nil {
		t.Fatal(err)
	}
	servers := got.GetJoin().GetIceServers()
	if servers[0].Urls[0] != "turn:203.0.113.7:443?transport=tcp" || servers[0].Username != "u" || servers[0].Credential != "c" ||
		servers[1].Urls[0] != "stun:stun.example:3478" {
		t.Fatalf("join's ICE servers: %v", servers)
	}

	reconnect, _ := proto.Marshal(&lkp.SignalResponse{Message: &lkp.SignalResponse_Reconnect{Reconnect: &lkp.ReconnectResponse{
		IceServers: []*lkp.ICEServer{{Urls: []string{"turns:" + TURNDomain + ":443?transport=tcp"}}}}}})
	if err := proto.Unmarshal(RewriteICE(reconnect, "[2001:db8::1]:56400"), &got); err != nil {
		t.Fatal(err)
	}
	if u := got.GetReconnect().GetIceServers()[0].Urls[0]; u != "turn:[2001:db8::1]:56400?transport=tcp" {
		t.Fatalf("reconnect's relay: %s", u)
	}

	other, _ := proto.Marshal(&lkp.SignalResponse{Message: &lkp.SignalResponse_Leave{Leave: &lkp.LeaveRequest{}}})
	if string(RewriteICE(other, "203.0.113.7:443")) != string(other) || string(RewriteICE([]byte("junk"), "h:1")) != "junk" {
		t.Fatal("a message without ICE servers changed")
	}
}

func TestRelayHost(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7:56400": "203.0.113.7:56400", "203.0.113.7": "203.0.113.7:443", "[2001:db8::1]:443": "[2001:db8::1]:443",
		"ptt.example": "ptt.example:443", "": "", "a/b:1": "", "x?y": "",
	} {
		if got := RelayHost(in); got != want {
			t.Errorf("RelayHost(%q) = %q, want %q", in, got, want)
		}
	}
}
