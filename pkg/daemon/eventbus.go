package daemon

import (
	"encoding/json"
	"sync"
)

// event is one server-sent message to the UI.
type event struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// eventBus is a tiny in-process pub/sub used to push state changes to the
// browser over Server-Sent Events. It never blocks a publisher: a slow
// subscriber simply drops messages.
type eventBus struct {
	mu   sync.Mutex
	subs map[chan event]struct{}
}

func newEventBus() *eventBus {
	return &eventBus{subs: make(map[chan event]struct{})}
}

// subscribe returns a new channel and an unsubscribe func.
// Publish broadcasts an event to all SSE subscribers.
func (b *eventBus) Publish(kind string, data any) { b.publish(kind, data) }

// Subscribe registers a listener channel and returns it with an unsubscribe func.
func (b *eventBus) Subscribe() (chan event, func()) { return b.subscribe() }

func (b *eventBus) subscribe() (chan event, func()) {
	ch := make(chan event, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
}

// publish marshals data and fans it out to all subscribers.
func (b *eventBus) publish(typ string, data any) {
	raw, err := json.Marshal(data)
	if err != nil {
		return
	}
	ev := event{Type: typ, Data: raw}
	b.mu.Lock()
	for ch := range b.subs {
		select {
		case ch <- ev:
		default: // drop for slow subscribers
		}
	}
	b.mu.Unlock()
}

// streamBus is the lossless variant for byte streams (a shell's output): a
// chunk dropped from a terminal stream garbles everything after it, so a
// subscriber that falls behind makes the publisher wait instead, the way a
// real terminal holds the process when it cannot keep up. Each subscriber
// has its own queue, drained into its channel by a goroutine; publish never
// blocks while holding the bus lock, so unsubscribing is always possible.
type streamBus struct {
	mu   sync.Mutex
	subs map[*streamSub]struct{}
}

// streamQueueCap bounds one subscriber's backlog (chunks of up to 32 KB of
// base64) before its publisher waits for room.
const streamQueueCap = 256

type streamSub struct {
	mu   sync.Mutex
	q    []event
	wake chan struct{} // signalled when the queue grows
	room chan struct{} // signalled when the queue shrinks
	gone chan struct{} // closed on unsubscribe
}

func newStreamBus() *streamBus {
	return &streamBus{subs: make(map[*streamSub]struct{})}
}

// subscribe returns a channel of events in publish order, and an unsubscribe
// func that closes it.
func (b *streamBus) subscribe() (chan event, func()) {
	s := &streamSub{wake: make(chan struct{}, 1), room: make(chan struct{}, 1), gone: make(chan struct{})}
	ch := make(chan event)
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	go func() {
		defer close(ch)
		for {
			s.mu.Lock()
			if len(s.q) == 0 {
				s.mu.Unlock()
				select {
				case <-s.wake:
					continue
				case <-s.gone:
					return
				}
			}
			ev := s.q[0]
			s.q = s.q[1:]
			if len(s.q) == 0 {
				s.q = nil
			}
			s.mu.Unlock()
			select {
			case s.room <- struct{}{}:
			default:
			}
			select {
			case ch <- ev:
			case <-s.gone:
				return
			}
		}
	}()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, s)
			b.mu.Unlock()
			close(s.gone)
		})
	}
}

// put appends the event to the subscriber's queue, waiting for room on a
// full one. It reports false once the subscriber has left.
func (s *streamSub) put(ev event) bool {
	for {
		s.mu.Lock()
		if len(s.q) < streamQueueCap {
			s.q = append(s.q, ev)
			s.mu.Unlock()
			select {
			case s.wake <- struct{}{}:
			default:
			}
			return true
		}
		s.mu.Unlock()
		select {
		case <-s.room:
		case <-s.gone:
			return false
		}
	}
}

// publish queues the event for every subscriber, in order.
func (b *streamBus) publish(typ string, data any) {
	raw, err := json.Marshal(data)
	if err != nil {
		return
	}
	ev := event{Type: typ, Data: raw}
	b.mu.Lock()
	subs := make([]*streamSub, 0, len(b.subs))
	for s := range b.subs {
		subs = append(subs, s)
	}
	b.mu.Unlock()
	for _, s := range subs {
		s.put(ev)
	}
}
