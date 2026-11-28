// Package scan implements a bounded-concurrency TCP port scanner using only
// the Go standard library.
package scan

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Result describes the state of one host/port pair.
type Result struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Open      bool   `json:"open"`
	Banner    string `json:"banner,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
}

// Config controls timeouts, parallelism and optional banner grabbing.
type Config struct {
	Timeout    time.Duration
	Workers    int
	GrabBanner bool
}

func (c Config) normalized() Config {
	if c.Timeout <= 0 {
		c.Timeout = 500 * time.Millisecond
	}
	if c.Workers < 1 {
		c.Workers = 1
	}
	if c.Workers > 512 {
		c.Workers = 512
	}
	return c
}

// ScanPort checks a single TCP port. It never returns an error: a failure to
// connect is represented by Open=false, which keeps worker loops simple.
func ScanPort(ctx context.Context, host string, port int, cfg Config) Result {
	cfg = cfg.normalized()
	result := Result{Host: host, Port: port}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	dialer := net.Dialer{Timeout: cfg.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	result.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		return result
	}
	defer conn.Close()

	result.Open = true
	if cfg.GrabBanner {
		_ = conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
		buffer := make([]byte, 256)
		n, _ := conn.Read(buffer)
		result.Banner = cleanBanner(buffer[:n])
	}
	return result
}

func cleanBanner(raw []byte) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, string(raw)))
}

type job struct {
	index int
	port  int
}

// ScanHost scans ports concurrently and returns them sorted by port number.
func ScanHost(ctx context.Context, host string, ports []int, cfg Config) []Result {
	cfg = cfg.normalized()
	results := make([]Result, len(ports))
	if len(ports) == 0 {
		return results
	}

	workers := cfg.Workers
	if workers > len(ports) {
		workers = len(ports)
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j.index] = ScanPort(ctx, host, j.port, cfg)
			}
		}()
	}
	for i, port := range ports {
		jobs <- job{index: i, port: port}
	}
	close(jobs)
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Port < results[j].Port
	})
	return results
}

// ParsePorts accepts "22,80,443", "1-1024" or a combination, and returns a
// sorted, duplicate-free list.
func ParsePorts(spec string) ([]int, error) {
	seen := make(map[int]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty port in %q", spec)
		}
		bounds := strings.Split(part, "-")
		switch len(bounds) {
		case 1:
			port, err := parsePort(bounds[0])
			if err != nil {
				return nil, err
			}
			seen[port] = true
		case 2:
			low, err := parsePort(bounds[0])
			if err != nil {
				return nil, err
			}
			high, err := parsePort(bounds[1])
			if err != nil {
				return nil, err
			}
			if low > high {
				return nil, fmt.Errorf("invalid reversed range %q", part)
			}
			for port := low; port <= high; port++ {
				seen[port] = true
			}
		default:
			return nil, fmt.Errorf("invalid port specification %q", part)
		}
	}

	ports := make([]int, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports, nil
}

func parsePort(value string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", strings.TrimSpace(value))
	}
	return port, nil
}

// ExpandCIDR turns an IPv4 CIDR into individual addresses. Large ranges are
// rejected so a typo cannot allocate gigabytes of memory.
func ExpandCIDR(cidr string) ([]string, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	ones, bits := network.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("only IPv4 CIDRs are supported: %s", cidr)
	}
	count := uint64(1) << uint(bits-ones)
	if count > 65536 {
		return nil, fmt.Errorf("CIDR %s has %d addresses; maximum is /16", cidr, count)
	}

	base := binary.BigEndian.Uint32(network.IP.To4())
	hosts := make([]string, 0, count)
	for i := uint64(0); i < count; i++ {
		address := make([]byte, 4)
		binary.BigEndian.PutUint32(address, base+uint32(i))
		hosts = append(hosts, net.IP(address).String())
	}
	return hosts, nil
}
