package service

import (
	"fmt"
	"net"
	"testing"
)

func TestHostAliasResolverRewriteHostPort(t *testing.T) {
	r := &hostAliasResolver{gatewayIP: net.IP{172, 17, 0, 1}}

	got, err := r.RewriteHostPort("host.pnet:3000")
	if err != nil {
		t.Fatalf("RewriteHostPort: %v", err)
	}
	if got != "172.17.0.1:3000" {
		t.Fatalf("got %q want 172.17.0.1:3000", got)
	}

	got, err = r.RewriteHostPort("HOST.PNET:8080")
	if err != nil {
		t.Fatalf("RewriteHostPort uppercase: %v", err)
	}
	if got != "172.17.0.1:8080" {
		t.Fatalf("got %q want 172.17.0.1:8080", got)
	}

	got, err = r.RewriteHostPort("host.pnet.")
	if err != nil {
		t.Fatalf("RewriteHostPort trailing dot: %v", err)
	}
	if got != "172.17.0.1" {
		t.Fatalf("got %q want 172.17.0.1", got)
	}

	got, err = r.RewriteHostPort("db.prod:5432")
	if err != nil {
		t.Fatalf("RewriteHostPort other host: %v", err)
	}
	if got != "db.prod:5432" {
		t.Fatalf("got %q want db.prod:5432", got)
	}

	got, err = r.RewriteHostPort("foo.host.pnet:80")
	if err != nil {
		t.Fatalf("RewriteHostPort subdomain: %v", err)
	}
	if got != "foo.host.pnet:80" {
		t.Fatalf("got %q want foo.host.pnet:80", got)
	}
}

func TestHostAliasResolverNoIP(t *testing.T) {
	old := gatewayLookup
	gatewayLookup = func() (net.IP, error) {
		return nil, fmt.Errorf("gateway lookup failed")
	}
	defer func() { gatewayLookup = old }()

	r := &hostAliasResolver{}
	_, err := r.RewriteHostPort("host.pnet:80")
	if err == nil {
		t.Fatal("expected error when gateway IP is unavailable")
	}
}
