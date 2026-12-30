package clientcfg

import "testing"

func TestLoopbackHTTPProxy(t *testing.T) {
	for _, tc := range []struct {
		server string
		want   bool
	}{
		{"127.0.0.1:8080", true},
		{"http://LOCALHOST:8080", true},
		{"[::1]:8080", true},
		{"http=127.0.0.1:8080;https=[::1]:8081", true},
		{"", false},
		{"proxy.example:8080", false},
		{"127.0.0.1:0", false},
		{"127.0.0.1:65536", false},
		{"socks://127.0.0.1:8080", false},
		{"http=127.0.0.1:8080", false},
		{"http=127.0.0.1:8080;https=proxy.example:8081", false},
		{"http=127.0.0.1:8080;https=127.0.0.1:8081;socks=127.0.0.1:8082", false},
	} {
		t.Run(tc.server, func(t *testing.T) {
			if got := loopbackHTTPProxy(tc.server); got != tc.want {
				t.Fatalf("loopback HTTP proxy = %t, want %t", got, tc.want)
			}
		})
	}
}
