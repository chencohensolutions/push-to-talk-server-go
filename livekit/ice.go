package livekit

import (
	"net"
	"strings"

	lkp "github.com/livekit/protocol/livekit"
	"google.golang.org/protobuf/proto"
)

// RewriteICE puts host (the address a phone reached the server at, "ip:port") in place of LiveKit's relay
// (TURNDomain) in a signalling message from LiveKit, as "turn:host?transport=tcp": the server's port passes TURN
// over TCP to LiveKit's relay (relayListener). Only the join and reconnect answers carry ICE servers; any other
// message, or one that doesn't decode, comes back as it was. Fields this version doesn't know are kept.
func RewriteICE(message []byte, host string) []byte {
	if !strings.Contains(string(message), TURNDomain) {
		return message
	}
	var msg lkp.SignalResponse
	if proto.Unmarshal(message, &msg) != nil {
		return message
	}
	var servers []*lkp.ICEServer
	switch m := msg.Message.(type) {
	case *lkp.SignalResponse_Join:
		servers = m.Join.GetIceServers()
	case *lkp.SignalResponse_Reconnect:
		servers = m.Reconnect.GetIceServers()
	default:
		return message
	}
	changed := false
	for _, s := range servers {
		for i, u := range s.Urls {
			if strings.HasPrefix(u, "turns:"+TURNDomain+":") {
				s.Urls[i] = "turn:" + host + "?transport=tcp"
				changed = true
			}
		}
	}
	if !changed {
		return message
	}
	out, err := proto.Marshal(&msg)
	if err != nil {
		return message
	}
	return out
}

// RelayHost is the address for RewriteICE from a request's Host ("ip:port", or a name; 443 when it names no
// port), or "" when it isn't one.
func RelayHost(requestHost string) string {
	host, port, err := net.SplitHostPort(requestHost)
	if err != nil {
		host, port = strings.Trim(requestHost, "[]"), "443"
	}
	if host == "" || strings.ContainsAny(host, "/?#@ ") || strings.ContainsAny(port, "/?#@ ") {
		return ""
	}
	return net.JoinHostPort(host, port)
}
