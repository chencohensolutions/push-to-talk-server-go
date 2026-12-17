package store

import (
	"path/filepath"
	"testing"
	"time"
)

// Watches and arrivals are in ptt.db: a server that restarts still has them, and an Ack after the restart answers.
func TestArrivalWatchesSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ptt.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	hen, dana := Device{User: "hen", Number: 1}, Device{User: "dana", Number: 1}
	now := time.Now()
	if err := s.Enqueue([]Queued{{To: dana, ID: "m1", Envelope: []byte("x"), Sender: "hen"}}, Limits{}, now); err != nil {
		t.Fatal(err)
	}
	w := Watch{Asker: hen, Peer: "dana", CreatedAt: now.UnixMilli()}
	if err := s.SetWatch(w, 2); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, _ := s.WatchesFor("hen", "dana", ""); len(got) != 1 || got[0] != w {
		t.Fatalf("watches after a restart: %+v", got)
	}
	if a, _ := s.Arrivals("dana", "hen", ""); len(a) != 1 || a[0].Taken {
		t.Fatalf("arrivals before the ack: %+v", a)
	}
	taken, err := s.Ack(dana, []string{"m1", "m1"})
	if err != nil || len(taken) != 1 || taken[0] != (Taken{Sender: "hen"}) {
		t.Fatalf("ack: %+v %v", taken, err)
	}
	if a, _ := s.Arrivals("dana", "hen", ""); len(a) != 1 || !a[0].Taken {
		t.Fatalf("arrivals after the ack: %+v", a)
	}
	if took, _ := s.TakeWatch(w); !took {
		t.Fatal("the watch wasn't there to take")
	}
	if took, _ := s.TakeWatch(w); took {
		t.Fatal("a watch taken twice")
	}

	// Bounded per device.
	for _, peer := range []string{"a", "b"} {
		if err := s.SetWatch(Watch{Asker: hen, Peer: peer}, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetWatch(Watch{Asker: hen, Peer: "c"}, 2); err != ErrTooManyWatches {
		t.Fatalf("a third watch: %v", err)
	}
	if err := s.SetWatch(Watch{Asker: hen, Peer: "a"}, 2); err != nil {
		t.Fatalf("renewing one: %v", err)
	}
}
