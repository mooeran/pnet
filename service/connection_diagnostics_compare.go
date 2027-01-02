package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	comparisonFetchInterval = time.Second
	maxComparisonObservers  = 64
	maxComparisonInFlight   = 4
	maxPathInfoInFlight     = 8
)

var errComparisonBusy = errors.New("observer snapshot rate limited")

type diagnosticFetch[T any] struct {
	started time.Time
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	value   T
	err     error
}

type diagnosticReads[K comparable, T any] struct {
	mu      sync.Mutex
	entries map[K]*diagnosticFetch[T]
}

func (d *diagnosticReads[K, T]) read(ctx context.Context, key K, maxActive int, timeout time.Duration,
	fetch func(context.Context) (T, error),
) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	d.mu.Lock()
	if f := d.entries[key]; f != nil && f.done != nil {
		if f.waiters >= maxComparisonObservers {
			d.mu.Unlock()
			return zero, errComparisonBusy
		}
		f.waiters++
		d.mu.Unlock()
		return d.wait(ctx, f)
	}
	now := time.Now()
	active := 0
	for key, prior := range d.entries {
		if prior.done == nil && now.Sub(prior.started) >= comparisonFetchInterval {
			delete(d.entries, key)
		} else if prior.done != nil {
			active++
		}
	}
	if d.entries[key] != nil || len(d.entries) >= maxComparisonObservers || active >= maxActive {
		d.mu.Unlock()
		return zero, errComparisonBusy
	}
	if d.entries == nil {
		d.entries = make(map[K]*diagnosticFetch[T])
	}

	// Share an in-flight read even if the first waiter disconnects.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	f := &diagnosticFetch[T]{started: now, done: make(chan struct{}), cancel: cancel, waiters: 1}
	d.entries[key] = f
	d.mu.Unlock()
	go func() {
		defer cancel()
		f.value, f.err = fetch(fetchCtx)
		d.mu.Lock()
		d.entries[key] = &diagnosticFetch[T]{started: f.started}
		close(f.done)
		d.mu.Unlock()
	}()
	return d.wait(ctx, f)
}

func (d *diagnosticReads[K, T]) wait(ctx context.Context, f *diagnosticFetch[T]) (T, error) {
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		f.waiters--
		if f.waiters == 0 {
			f.cancel()
		}
	}()
	select {
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	case <-f.done:
		return f.value, f.err
	}
}

func (b *webuiBackend) comparisonSnapshot(ctx context.Context, name string) (webui.NodeConnectionsResponse, error) {
	r := b.runtime
	if name != r.currentIdentity().PeerName && !r.currentIdentity().HasRole("config-admin") {
		return webui.NodeConnectionsResponse{}, webui.ErrForbidden
	}
	d := r.diagnostics
	if d == nil {
		return b.NodeConnections(ctx, name)
	}
	return d.snapshots.read(ctx, name, maxComparisonInFlight, syncStreamTimeout, func(ctx context.Context) (webui.NodeConnectionsResponse, error) {
		return b.NodeConnections(ctx, name)
	})
}

func (b *webuiBackend) NodeConnectionPair(ctx context.Context, observer, target string) (webui.NodeConnectionPairResponse, error) {
	out := webui.NodeConnectionPairResponse{
		Observer: webui.ConnectionSide{PeerName: observer},
		Target:   webui.ConnectionSide{PeerName: target},
		Rows:     []webui.ConnectionComparisonRow{},
	}
	if observer == "" || target == "" || observer == target {
		return out, fmt.Errorf("%w: comparison requires two node names", webui.ErrInvalidName)
	}
	if b.runtime.host == nil {
		return out, webui.ErrDisabled
	}

	var observerSnap, targetSnap webui.NodeConnectionsResponse
	load := func(side *webui.ConnectionSide, dst *webui.NodeConnectionsResponse) {
		snap, err := b.comparisonSnapshot(ctx, side.PeerName)
		side.Status = diagnosticsErrorStatus(ctx, err)
		if err == nil {
			*dst = snap
			side.PeerID = snap.PeerID
			side.CollectedAt = snap.CollectedAt
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { load(&out.Observer, &observerSnap) })
	wg.Go(func() { load(&out.Target, &targetSnap) })
	wg.Wait()

	observerID := observerSnap.PeerID
	if observerID == "" {
		observerID = b.runtime.knownComparisonPeer(observer)
	}
	targetID := targetSnap.PeerID
	if targetID == "" {
		targetID = b.runtime.knownComparisonPeer(target)
	}
	if out.Observer.Status == "ok" && out.Target.Status == "ok" {
		ms := out.Observer.CollectedAt.Sub(out.Target.CollectedAt).Abs().Milliseconds()
		out.SampleDeltaMS = &ms
	}
	observerRows := comparisonRowsTo(observerSnap.Connections, targetID, target, out.Target.Status == "ok")
	targetRows := comparisonRowsTo(targetSnap.Connections, observerID, observer, out.Observer.Status == "ok")
	// Uniqueness covers the whole authenticated snapshot, including rows
	// for peers other than the two being displayed.
	observerKeys := indexComparisonRows(observerRows, observerSnap.Connections)
	targetKeys := indexComparisonRows(targetRows, targetSnap.Connections)
	allowPair := out.Observer.Status == "ok" && out.Target.Status == "ok"
	out.Rows = compareConnectionRows(observerRows, targetRows, observerKeys, targetKeys, allowPair)

	loadInfo := func(side *webui.ConnectionSide, counterpart string) {
		if side.Status != "ok" {
			return
		}
		observerPeer, err := peer.Decode(side.PeerID)
		if err != nil {
			side.PathInfoStatus = "unavailable"
			return
		}
		targetPeer, err := peer.Decode(counterpart)
		if err != nil {
			side.PathInfoStatus = "unavailable"
			return
		}
		info, err := b.runtime.readPathInfo(ctx, side.PeerName, observerPeer, targetPeer)
		side.PathInfoStatus = diagnosticsErrorStatus(ctx, err)
		if err == nil {
			side.PathInfo = info
		}
	}
	wg.Go(func() { loadInfo(&out.Observer, targetID) })
	wg.Go(func() { loadInfo(&out.Target, observerID) })
	wg.Wait()
	return out, nil
}

func (r *nodeRuntime) knownComparisonPeer(name string) string {
	if r.currentIdentity().PeerName == name {
		return r.host.ID().String()
	}
	if r.verifiedPeers != nil {
		for _, id := range r.host.Network().Peers() {
			if identity, ok := r.verifiedPeers.VerifiedIdentity(id); ok && identity.PeerName == name {
				return id.String()
			}
		}
	}
	if r.registry != nil {
		if rec, ok := r.registry.get(name); ok {
			return rec.PeerID
		}
	}
	return ""
}

func comparisonRowsTo(rows []webui.PeerConnection, id, name string, verified bool) []webui.PeerConnection {
	var out []webui.PeerConnection
	for _, row := range rows {
		if row.PeerID == id || !verified && row.PeerName == name {
			out = append(out, row)
		}
	}
	return out
}

type comparisonPairIndex struct {
	index int
	count int
}

func indexComparisonRows(rows, snapshot []webui.PeerConnection) map[string]comparisonPairIndex {
	index := make(map[string]comparisonPairIndex)
	for i, row := range rows {
		if validPairKey(row.PairKey) {
			index[row.PairKey] = comparisonPairIndex{index: i}
		}
	}
	for _, row := range snapshot {
		if key, ok := index[row.PairKey]; ok {
			key.count++
			index[row.PairKey] = key
		}
	}
	return index
}

// The caller has already filtered each snapshot to the other side's verified
// PeerID. Counts are taken before joining, so duplicate keys cannot select an
// arbitrary winner.
func compareConnectionRows(observer, target []webui.PeerConnection, observerKeys, targetKeys map[string]comparisonPairIndex, allowPair bool) []webui.ConnectionComparisonRow {
	matched := make(map[int]bool)
	rows := make([]webui.ConnectionComparisonRow, 0, len(observer)+len(target))

	status := func(c webui.PeerConnection) string {
		switch {
		case observerKeys[c.PairKey].count > 1 || targetKeys[c.PairKey].count > 1:
			return "duplicate"
		case validPairKey(c.PairKey):
			return "one_sided"
		case c.ConnRef == "" || c.PairStatus == "unsupported":
			return "old_peer"
		default:
			return "unpaired"
		}
	}
	for _, a := range observer {
		state := status(a)
		key := a.PairKey
		a.PairKey = ""
		row := webui.ConnectionComparisonRow{Observer: &a, Status: state}
		m, ok := targetKeys[key]
		if allowPair && state == "one_sided" && ok {
			b := target[m.index]
			b.PairKey = ""
			matched[m.index] = true
			row.Target = &b
			row.Status = "paired"
			if a.RemoteLayer == "wss" && b.RemoteLayer == "ws" ||
				a.RemoteLayer == "ws" && b.RemoteLayer == "wss" {
				row.Note = "ws_tls_boundary"
			}
		} else if state == "one_sided" {
			row.Note = "remote_unsampled"
		}
		rows = append(rows, row)
	}
	for i, b := range target {
		if matched[i] {
			continue
		}
		state := status(b)
		b.PairKey = ""
		row := webui.ConnectionComparisonRow{Target: &b, Status: state}
		if state == "one_sided" {
			row.Note = "remote_unsampled"
		}
		rows = append(rows, row)
	}
	return rows
}
