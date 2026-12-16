package model

import (
	"slices"
	"testing"
)

func TestMergeSymbols(t *testing.T) {
	a := []string{"net/http.http2Transport.RoundTrip", "net/http.Client.Do", "golang.org/x/net/http2.Transport.newClientConn"}
	b := []string{"net/http.Client.Do", "golang.org/x/net/http2.Transport.RoundTrip", "net/url.parseQuery"}
	want := []string{
		"golang.org/x/net/http2.Transport.RoundTrip", "net/http.Client.Do",
		"golang.org/x/net/http2.Transport.newClientConn", "net/http.http2Transport.RoundTrip", "net/url.parseQuery",
	}
	if got := MergeSymbols(a, b); !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if a[0] != "net/http.http2Transport.RoundTrip" {
		t.Error("changed its arguments")
	}
	if got := MergeSymbols(nil, nil); len(got) != 0 {
		t.Errorf("nothing: %v", got)
	}
}
