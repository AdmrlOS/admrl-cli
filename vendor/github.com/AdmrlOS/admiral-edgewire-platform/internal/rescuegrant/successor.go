package grant

import (
	"sync"
	"time"
)

// Change classifies an accepted successor (spec/grant.md section 5 rule 5).
type Change int

const (
	Renewal Change = iota
	Upgrade
	Shrink
)

func (c Change) String() string { return [...]string{"renewal", "upgrade", "shrink"}[c] }

// Tracker holds the per-session state a verifier needs to judge successors
// (spec/grant.md section 5): the last accepted grant, the highest accepted rev
// and the number of accepted upgrades. It is safe for concurrent use. Both the
// device and the client keep one; only the device sets Available.
type Tracker struct {
	// Available, if set, reports whether every added target is a service of
	// the current binding (rule 6). The returned error is wrapped as
	// ErrTargetDenied.
	Available func(added []string) error
	// RenewalOnly restricts successors to pure renewals and ignores rev: the
	// internal rescue application, whose grants have no revisions.
	RenewalOnly bool

	mu       sync.Mutex
	cur      *Grant
	highRev  uint64
	upgrades int
}

// NewTracker starts tracking at the first accepted grant.
func NewTracker(first *Grant) *Tracker {
	return &Tracker{cur: first, highRev: first.Rev}
}

// RestoreTracker resumes tracking from persisted state: the last accepted
// grant, the highest accepted rev (rule 3 requires it to survive restarts)
// and the upgrades accepted so far.
func RestoreTracker(cur *Grant, highRev uint64, upgrades int) *Tracker {
	if highRev < cur.Rev {
		highRev = cur.Rev
	}
	return &Tracker{cur: cur, highRev: highRev, upgrades: upgrades}
}

// Current is the last accepted grant.
func (t *Tracker) Current() *Grant {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur
}

// HighestRev is the highest accepted rev, which a verifier must persist.
func (t *Tracker) HighestRev() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.highRev
}

// Upgrades is the number of accepted upgrades.
func (t *Tracker) Upgrades() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.upgrades
}

// Check judges nu as a successor of the last accepted grant without
// committing it (nu must already have passed Verify, rule 1). It returns the
// change kind. Errors wrap ErrInvalid, ErrTargetDenied or ErrLimitExceeded.
func (t *Tracker) Check(nu *Grant, now time.Time) (Change, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.check(nu, now)
}

func (t *Tracker) check(nu *Grant, now time.Time) (Change, error) {
	old := t.cur
	if !Immutable(old, nu) { // rule 2
		return 0, bad("successor changes immutable fields")
	}
	if !t.RenewalOnly && nu.Rev <= t.highRev { // rule 3
		return 0, bad("rev %d not above %d", nu.Rev, t.highRev)
	}
	if nu.EXP < old.EXP { // rule 4
		return 0, bad("successor shortens grant")
	}
	if nu.NBF > now.Add(MaxSkew).Unix() {
		return 0, bad("successor not yet valid")
	}
	added, removed := diff(old.Targets, nu.Targets) // rule 5
	var kind Change
	switch {
	case len(added) == 0 && len(removed) == 0:
		kind = Renewal
	case len(removed) == 0:
		kind = Upgrade
	case len(added) == 0:
		kind = Shrink
	default:
		return 0, bad("successor adds and removes targets")
	}
	if len(nu.Targets) == 0 {
		return 0, bad("successor has no targets")
	}
	if t.RenewalOnly && kind != Renewal {
		return 0, bad("rescue grants renew without changing targets")
	}
	if kind == Upgrade {
		if t.Available != nil { // rule 6
			if err := t.Available(added); err != nil {
				return 0, wrap(ErrTargetDenied, err)
			}
		}
		if t.upgrades >= MaxUpgrades { // rule 7
			return 0, wrap(ErrLimitExceeded, nil)
		}
	}
	return kind, nil
}

// Accept is Check followed by commit: nu becomes the last accepted grant,
// its rev the highest, and an upgrade is counted. The returned slice holds
// the targets removed by a shrink (nil otherwise).
func (t *Tracker) Accept(nu *Grant, now time.Time) (Change, []string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	kind, err := t.check(nu, now)
	if err != nil {
		return 0, nil, err
	}
	var removed []string
	if kind == Shrink {
		_, removed = diff(t.cur.Targets, nu.Targets)
	}
	t.cur = nu
	if nu.Rev > t.highRev {
		t.highRev = nu.Rev
	}
	if kind == Upgrade {
		t.upgrades++
	}
	return kind, removed, nil
}

type wrapped struct {
	sentinel error
	cause    error
}

func (w *wrapped) Error() string {
	if w.cause == nil {
		return w.sentinel.Error()
	}
	return w.sentinel.Error() + ": " + w.cause.Error()
}
func (w *wrapped) Unwrap() []error { return []error{w.sentinel, w.cause} }

func wrap(sentinel, cause error) error {
	if cause == nil {
		return sentinel
	}
	return &wrapped{sentinel, cause}
}

// diff returns the elements only in b (added) and only in a (removed).
func diff(a, b []string) (added, removed []string) {
	in := func(s []string) map[string]bool {
		m := make(map[string]bool, len(s))
		for _, x := range s {
			m[x] = true
		}
		return m
	}
	ma, mb := in(a), in(b)
	for _, x := range b {
		if !ma[x] {
			added = append(added, x)
		}
	}
	for _, x := range a {
		if !mb[x] {
			removed = append(removed, x)
		}
	}
	return
}
