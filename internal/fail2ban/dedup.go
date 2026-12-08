package fail2ban

import (
	"net/netip"
	"sync"
	"time"
)

const defaultDeduperLimit = 1024

type dedupKey struct {
	jail string
	ip   netip.Addr
}

type dedupLast struct {
	kind string
	at   time.Time
}

// Deduper suppresses exact duplicate deliveries of the same transition while
// still allowing Ban -> Unban -> Ban sequences and keeping jails independent.
// The zero value is ready to use and bounded to defaultDeduperLimit peers.
// Set Limit before first use to choose a different bound. It is safe for
// concurrent use.
type Deduper struct {
	// Limit is the maximum number of distinct (jail, address) pairs tracked.
	// A non-positive value uses defaultDeduperLimit.
	Limit int

	mu    sync.Mutex
	last  map[dedupKey]dedupLast
	order []dedupKey
}

// New reports whether e has not been seen as the most recent identical
// transition for its (jail, address) pair. A repeat of the same kind at the
// same instant is treated as a duplicate; any change of kind or time is new.
func (d *Deduper) New(e Event) bool {
	key := dedupKey{jail: e.Jail, ip: e.IP}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.last == nil {
		d.last = make(map[dedupKey]dedupLast)
	}
	limit := d.Limit
	if limit <= 0 {
		limit = defaultDeduperLimit
	}

	if prev, ok := d.last[key]; ok {
		if prev.kind == e.Kind && prev.at.Equal(e.At) {
			return false
		}
		d.last[key] = dedupLast{kind: e.Kind, at: e.At}
		return true
	}

	for len(d.last) >= limit && len(d.order) > 0 {
		oldest := d.order[0]
		d.order = d.order[1:]
		delete(d.last, oldest)
	}
	d.last[key] = dedupLast{kind: e.Kind, at: e.At}
	d.order = append(d.order, key)
	return true
}
