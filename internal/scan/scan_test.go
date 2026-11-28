package scan

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestScanPortOpenWithBanner(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	}()

	result := ScanPort(context.Background(), "127.0.0.1", port, Config{GrabBanner: true})
	if !result.Open {
		t.Fatalf("expected port %d to be open: %+v", port, result)
	}
	if !strings.Contains(result.Banner, "OpenSSH") {
		t.Fatalf("unexpected banner %q", result.Banner)
	}
	if strings.Contains(result.Banner, "\r") {
		t.Fatalf("banner still contains control characters: %q", result.Banner)
	}
}

func TestScanPortClosed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	result := ScanPort(context.Background(), "127.0.0.1", port, Config{Timeout: 200 * time.Millisecond})
	if result.Open {
		t.Fatalf("expected port %d to be closed", port)
	}
}

func TestScanHostReturnsSortedResults(t *testing.T) {
	var listeners []net.Listener
	var ports []int
	for i := 0; i < 3; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()

	ports = []int{ports[2], ports[0], ports[1]}
	results := ScanHost(context.Background(), "127.0.0.1", ports, Config{Workers: 2})
	if len(results) != 3 {
		t.Fatalf("got %d results, want 3", len(results))
	}
	for i := 1; i < len(results); i++ {
		if results[i-1].Port > results[i].Port {
			t.Fatalf("results not sorted: %+v", results)
		}
	}
	for _, result := range results {
		if !result.Open {
			t.Fatalf("port %d should be open", result.Port)
		}
	}
}

func TestScanHostRespectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := ScanHost(ctx, "127.0.0.1", []int{80, 443}, Config{})
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	for _, result := range results {
		if result.Open {
			t.Fatalf("cancelled scan reported port %d open", result.Port)
		}
	}
}

func TestScanHostEmptyInput(t *testing.T) {
	if got := ScanHost(context.Background(), "127.0.0.1", nil, Config{}); len(got) != 0 {
		t.Fatalf("expected no results, got %v", got)
	}
}

func TestParsePorts(t *testing.T) {
	tests := []struct {
		spec string
		want []int
	}{
		{"22,80,443", []int{22, 80, 443}},
		{"80,80,22", []int{22, 80}},
		{"1-4,9", []int{1, 2, 3, 4, 9}},
		{" 443 , 22 ", []int{22, 443}},
	}
	for _, tt := range tests {
		got, err := ParsePorts(tt.spec)
		if err != nil {
			t.Fatalf("ParsePorts(%q): %v", tt.spec, err)
		}
		if len(got) != len(tt.want) {
			t.Fatalf("ParsePorts(%q) = %v, want %v", tt.spec, got, tt.want)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("ParsePorts(%q) = %v, want %v", tt.spec, got, tt.want)
			}
		}
	}
}

func TestParsePortsRejectsInvalidInput(t *testing.T) {
	for _, spec := range []string{"", "0", "65536", "abc", "3-1", "80-", "-5", "1,,2", "1-2-3"} {
		if _, err := ParsePorts(spec); err == nil {
			t.Fatalf("ParsePorts(%q) should have failed", spec)
		}
	}
}

func TestExpandCIDR(t *testing.T) {
	hosts, err := ExpandCIDR("192.0.2.0/30")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"}
	if len(hosts) != len(want) {
		t.Fatalf("got %v, want %v", hosts, want)
	}
	for i := range hosts {
		if hosts[i] != want[i] {
			t.Fatalf("got %v, want %v", hosts, want)
		}
	}
}

func TestExpandCIDRRejectsLargeAndIPv6(t *testing.T) {
	for _, cidr := range []string{"not-a-cidr", "2001:db8::/126", "10.0.0.0/8"} {
		if _, err := ExpandCIDR(cidr); err == nil {
			t.Fatalf("ExpandCIDR(%q) should have failed", cidr)
		}
	}
}

func TestCleanBanner(t *testing.T) {
	if got := cleanBanner([]byte("hello\r\n\t world\x00")); got != "hello world" {
		t.Fatalf("unexpected cleaned banner %q", got)
	}
}
