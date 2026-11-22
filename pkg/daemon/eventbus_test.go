package daemon

import (
	"fmt"
	"testing"
	"time"
)

// A slow subscriber loses nothing and sees every chunk in order; the
// publisher waits for it instead.
func TestStreamBusLossless(t *testing.T) {
	b := newStreamBus()
	ch, unsub := b.subscribe()
	defer unsub()
	const n = streamQueueCap * 4
	done := make(chan struct{})
	go func() {
		for i := 0; i < n; i++ {
			b.publish("data", fmt.Sprint(i))
		}
		close(done)
	}()
	for i := 0; i < n; i++ {
		if i%100 == 0 {
			time.Sleep(time.Millisecond) // fall behind on purpose
		}
		ev := <-ch
		if want := fmt.Sprintf("%q", fmt.Sprint(i)); string(ev.Data) != want {
			t.Fatalf("event %d: got %s, want %s", i, ev.Data, want)
		}
	}
	<-done
}

// Unsubscribing frees a publisher blocked on that subscriber's full queue
// and closes the channel.
func TestStreamBusUnsubscribeUnblocks(t *testing.T) {
	b := newStreamBus()
	ch, unsub := b.subscribe()
	published := make(chan struct{})
	go func() {
		for i := 0; i < streamQueueCap+10; i++ {
			b.publish("data", i)
		}
		close(published)
	}()
	select {
	case <-published:
		t.Fatal("publisher never waited for a reader")
	case <-time.After(50 * time.Millisecond):
	}
	unsub()
	unsub() // twice is fine
	select {
	case <-published:
	case <-time.After(time.Second):
		t.Fatal("publisher still blocked after unsubscribe")
	}
	for range ch {
	}
	b.publish("data", "nobody") // no subscribers: returns at once
}
