package vpn

import (
	"bufio"
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pnet/config"
)

type clientFixtureTUN struct {
	outbound chan []byte
	closed   chan struct{}
}

func (d *clientFixtureTUN) ReadPacket() ([]byte, error) {
	select {
	case packet := <-d.outbound:
		return packet, nil
	case <-d.closed:
		return nil, net.ErrClosed
	}
}

func (d *clientFixtureTUN) WritePacket([]byte) error {
	return errors.New("received an unexpected VPN packet")
}

type clientFixtureStream struct {
	net.Conn
	failWrite  bool
	writes     int
	closeCalls int
}

func (s *clientFixtureStream) Write(p []byte) (int, error) {
	s.writes++
	if s.failWrite {
		return 0, net.ErrClosed
	}
	return s.Conn.Write(p)
}

func (s *clientFixtureStream) Close() error {
	s.closeCalls++
	return s.Conn.Close()
}

func TestClientStreamFailureKeepsFullTunnelNetwork(t *testing.T) {
	for _, name := range []string{"read failure", "write failure"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dev := &clientFixtureTUN{outbound: make(chan []byte, 1), closed: make(chan struct{})}
				local, remote := net.Pipe()
				defer remote.Close()
				stream := &clientFixtureStream{Conn: local, failWrite: name == "write failure"}
				var teardowns, releases, refreshes int
				session := &clientSession{
					cfg: config.VpnConfig{AllowDefaultRoute: true},
					teardownNetwork: func() {
						teardowns++
						close(dev.closed)
					},
					syncExcludeHosts: func([]net.IP) error {
						refreshes++
						return nil
					},
				}
				svc := &Service{client: session}
				defer svc.Close()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				session.startForwarding(ctx, dev, stream, bufio.NewReader(stream), func() { releases++ })
				// A read failure must release the stream while the other loop
				// is still blocked on the device.
				synctest.Wait()
				if stream.failWrite {
					dev.outbound <- []byte{0x45}
				} else {
					_ = remote.Close()
				}
				synctest.Wait()
				if releases != 1 || stream.closeCalls != 1 || teardowns != 0 {
					t.Fatalf("after stream failure: releases=%d closes=%d network teardowns=%d",
						releases, stream.closeCalls, teardowns)
				}
				if stream.failWrite && stream.writes != 1 {
					t.Fatalf("stream writes=%d, want one failing write", stream.writes)
				}
				svc.RefreshRegistryExcludes()
				if refreshes != 1 {
					t.Fatalf("route refreshes while service owns the network=%d, want 1", refreshes)
				}

				svc.Close()
				session.Close()
				synctest.Wait()
				if releases != 1 || stream.closeCalls != 1 || teardowns != 1 {
					t.Fatalf("after service close: releases=%d closes=%d network teardowns=%d",
						releases, stream.closeCalls, teardowns)
				}
			})
		})
	}
}

func TestClientRegistryRefreshLosesOwnershipOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		snapshotStarted, resumeSnapshot := make(chan struct{}), make(chan struct{})
		var updates, teardowns int
		session := &clientSession{
			registryAddrs: RuntimeRegistry{Addrs: func() []string {
				close(snapshotStarted)
				<-resumeSnapshot
				return []string{"/ip4/192.0.2.5/tcp/4001"}
			}},
			syncExcludeHosts: func([]net.IP) error {
				updates++
				return nil
			},
			teardownNetwork: func() { teardowns++ },
		}
		svc := &Service{client: session}
		refreshed := make(chan struct{})
		go func() {
			defer close(refreshed)
			svc.RefreshRegistryExcludes()
		}()
		<-snapshotStarted
		svc.Close()
		close(resumeSnapshot)
		<-refreshed
		svc.RefreshRegistryExcludes()
		if updates != 0 || teardowns != 1 {
			t.Fatalf("after close and stale refresh: route mutations=%d network teardowns=%d", updates, teardowns)
		}
	})
}

func TestClientCloseWaitsForRouteRefresh(t *testing.T) {
	installing, resumeInstall := make(chan struct{}), make(chan struct{})
	closeStarted, closed := make(chan struct{}), make(chan struct{})
	operations := make(chan string, 2)
	session := &clientSession{
		syncExcludeHosts: func([]net.IP) error {
			close(installing)
			<-resumeInstall
			operations <- "refresh"
			return nil
		},
		teardownNetwork: func() { operations <- "close" },
	}
	svc := &Service{client: session}
	var workers sync.WaitGroup
	workers.Go(svc.RefreshRegistryExcludes)
	<-installing
	workers.Go(func() {
		close(closeStarted)
		svc.Close()
		close(closed)
	})
	<-closeStarted
	select {
	case <-closed:
		t.Error("service closed before the route mutation completed")
	case <-time.After(20 * time.Millisecond):
	}
	close(resumeInstall)
	workers.Wait()
	close(operations)
	var order []string
	for operation := range operations {
		order = append(order, operation)
	}
	if !slices.Equal(order, []string{"refresh", "close"}) {
		t.Fatalf("route operation order %v", order)
	}
}
