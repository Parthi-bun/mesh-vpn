package device

import (
	"math/rand/v2"
	"time"
)

// These intervals are part of the protocol. Together they make a connection look
// permanent to applications without any messages being sent while it is idle.
const (
	// rekeyTimeout is how long to wait for a response before starting over.
	rekeyTimeout = 5 * time.Second
	// maxRekeyJitter is added at random so that two nodes that start a handshake at
	// the same moment don't stay in step.
	maxRekeyJitter = 334 * time.Millisecond
	// rekeyAttemptTime is how long to keep trying while there is no traffic. maxAttempts is
	// how many times that repeats the first attempt.
	rekeyAttemptTime = 90 * time.Second
	maxAttempts      = int(rekeyAttemptTime / rekeyTimeout)

	// keepaliveTimeout is how long a node may leave data unanswered. Because a peer
	// can count on hearing something by then, silence means that it is gone.
	keepaliveTimeout = 10 * time.Second

	// forgetKeysAfter is how long keys stay in memory without a new session.
	forgetKeysAfter = 3 * rejectAfterTime
)

// timers holds what a peer will do if nothing else happens first. The methods of
// peer in this file are the events that set and stop them.
type timers struct {
	// retryHandshake runs when an initiation has gone unanswered. handshakeAttempts is how
	// many have been sent since there was a reason to.
	retryHandshake    *timer
	handshakeAttempts int
	// unanswered means that the last one hasn't been answered yet, and hasn't been counted as a timeout.
	unanswered bool

	// answerData sends a keepalive when data has arrived and nothing has been sent
	// since.
	answerData *timer

	// replaceSession runs when data has been sent and nothing has come back.
	replaceSession *timer

	forgetKeys *timer

	persistentKeepalive *timer
	persistentInterval  time.Duration
}

func newTimers(p *peer, persistentInterval time.Duration) timers {
	return timers{
		retryHandshake:      newTimer(p, p.retryHandshake),
		answerData:          newTimer(p, p.sendKeepalive),
		replaceSession:      newTimer(p, p.replaceSession),
		forgetKeys:          newTimer(p, p.forgetKeys),
		persistentKeepalive: newTimer(p, p.sendKeepalive),
		persistentInterval:  persistentInterval,
	}
}

func (t *timers) stopAll() {
	for _, timer := range []*timer{
		t.retryHandshake, t.answerData, t.replaceSession, t.forgetKeys, t.persistentKeepalive,
	} {
		timer.stop()
	}
}

// Events. The caller holds p.mu.

// initiationSent notes that a response is now expected.
func (p *peer) initiationSent() {
	p.timers.unanswered = true
	p.timers.retryHandshake.reset(rekeyTimeout + jitter())
}

// answerOverdue notes that the last initiation won't be answered any more. If there is none, nothing happens.
func (p *peer) answerOverdue() {
	if p.timers.unanswered {
		p.timers.unanswered = false
		p.timeouts++
	}
}

// handshakeCompleted notes that both sides have the same keys.
func (p *peer) handshakeCompleted() {
	p.timers.retryHandshake.stop()
	p.timers.handshakeAttempts = 0
	p.timers.unanswered = false
}

// sessionDerived notes that there are new keys to forget eventually.
func (p *peer) sessionDerived() {
	p.timers.forgetKeys.reset(forgetKeysAfter)
}

// dataSent notes that the peer now owes an answer, if only a keepalive.
func (p *peer) dataSent() {
	if !p.timers.replaceSession.pending() {
		p.timers.replaceSession.reset(keepaliveTimeout + rekeyTimeout + jitter())
	}
}

// dataReceived notes that this node now owes an answer.
func (p *peer) dataReceived() {
	if !p.timers.answerData.pending() {
		p.timers.answerData.reset(keepaliveTimeout)
	}
}

// authenticatedSent notes that the peer will soon hear from this node.
func (p *peer) authenticatedSent() {
	p.timers.answerData.stop()
	p.delayPersistentKeepalive()
}

// authenticatedReceived notes that the peer is alive.
func (p *peer) authenticatedReceived() {
	p.timers.replaceSession.stop()
	p.delayPersistentKeepalive()
}

func (p *peer) delayPersistentKeepalive() {
	if p.timers.persistentInterval > 0 {
		p.timers.persistentKeepalive.reset(p.timers.persistentInterval)
	}
}

// Actions, run when a timer expires. The timer holds p.mu.

func (p *peer) retryHandshake() {
	p.answerOverdue()
	if p.timers.handshakeAttempts > maxAttempts {
		if p.pq != nil {
			p.abandonPendingHandshake()
		}
		p.log.Info("handshake failed", "attempts", p.timers.handshakeAttempts)
		p.timers.answerData.stop()
		if len(p.staged) > 0 {
			p.device.drop(p.log, noAnswer, len(p.staged))
			p.staged = nil
		}
		if !p.timers.forgetKeys.pending() {
			p.timers.forgetKeys.reset(forgetKeysAfter)
		}
		return
	}
	p.sendInitiation()
}

func (p *peer) replaceSession() {
	p.log.Debug("peer stopped responding")
	p.startHandshake()
}

func jitter() time.Duration { return rand.N(maxRekeyJitter) }

// timer runs an action with a peer's mutex held.
//
// A time.Timer alone isn't enough. Its action may already have started and be
// waiting for the mutex when the timer is stopped or reset, so the deadline
// decides whether to go ahead.
type timer struct {
	deadline time.Time // Zero while the timer isn't pending.
	impl     *time.Timer
}

func newTimer(p *peer, action func()) *timer {
	t := new(timer)
	t.impl = time.AfterFunc(time.Hour, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !t.pending() || time.Now().Before(t.deadline) {
			return
		}
		t.deadline = time.Time{}
		action()
	})
	t.impl.Stop()
	return t
}

func (t *timer) pending() bool { return !t.deadline.IsZero() }

func (t *timer) reset(after time.Duration) {
	t.deadline = time.Now().Add(after)
	t.impl.Reset(after)
}

func (t *timer) stop() {
	t.deadline = time.Time{}
	t.impl.Stop()
}
