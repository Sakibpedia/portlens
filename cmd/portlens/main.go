// Command portlens scans hosts for open TCP ports and triages the results.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Sakibpedia/portlens/internal/risk"
	"github.com/Sakibpedia/portlens/internal/scan"
)

type row struct {
	Host      string     `json:"host"`
	Port      int        `json:"port"`
	Banner    string     `json:"banner,omitempty"`
	LatencyMS int64      `json:"latency_ms"`
	Risk      risk.Level `json:"risk"`
}

func main() {
	hostsFlag := flag.String("hosts", "127.0.0.1", "comma-separated hosts to scan")
	cidrFlag := flag.String("cidr", "", "IPv4 CIDR to expand into targets")
	portsFlag := flag.String("ports", "22,80,443", "ports: 22,80,443 or 1-1024")
	workers := flag.Int("workers", 64, "maximum concurrent connections")
	timeout := flag.Duration("timeout", 500*time.Millisecond, "per-connection timeout")
	grabBanner := flag.Bool("banner", false, "read a service banner after connecting")
	format := flag.String("format", "text", "output format: text, json or csv")
	minRisk := flag.String("min-risk", "low", "minimum risk level: low, medium or high")
	flag.Parse()

	ports, err := scan.ParsePorts(*portsFlag)
	fail(err)
	hosts, err := buildHosts(*hostsFlag, *cidrFlag)
	fail(err)

	minimum := risk.Level(strings.ToLower(*minRisk))
	if risk.Rank(minimum) < 0 {
		fail(fmt.Errorf("unknown risk level %q", *minRisk))
	}
	switch *format {
	case "text", "json", "csv":
	default:
		fail(fmt.Errorf("unknown format %q", *format))
	}

	config := scan.Config{
		Timeout:    *timeout,
		Workers:    *workers,
		GrabBanner: *grabBanner,
	}

	rows := make([]row, 0)
	for _, host := range hosts {
		for _, result := range scan.ScanHost(context.Background(), host, ports, config) {
			if !result.Open {
				continue
			}
			level := risk.Score(result.Port, result.Banner)
			if risk.Rank(level) < risk.Rank(minimum) {
				continue
			}
			rows = append(rows, row{
				Host:      result.Host,
				Port:      result.Port,
				Banner:    result.Banner,
				LatencyMS: result.LatencyMS,
				Risk:      level,
			})
		}
	}

	switch *format {
	case "json":
		fail(json.NewEncoder(os.Stdout).Encode(rows))
	case "csv":
		renderCSV(rows)
	default:
		renderText(rows)
	}
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "portlens:", err)
		os.Exit(1)
	}
}

func buildHosts(hostsFlag, cidrFlag string) ([]string, error) {
	var hosts []string
	if cidrFlag != "" {
		expanded, err := scan.ExpandCIDR(cidrFlag)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, expanded...)
	}
	for _, host := range strings.Split(hostsFlag, ",") {
		if trimmed := strings.TrimSpace(host); trimmed != "" {
			hosts = append(hosts, trimmed)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no targets: pass -hosts or -cidr")
	}
	return hosts, nil
}

func renderText(rows []row) {
	fmt.Printf("%-16s %6s  %-8s %-9s %s\n", "HOST", "PORT", "RISK", "LATENCY", "BANNER")
	for _, item := range rows {
		banner := item.Banner
		if len(banner) > 40 {
			banner = banner[:40] + "..."
		}
		fmt.Printf("%-16s %6d  %-8s %-9s %s\n",
			item.Host, item.Port, item.Risk,
			fmt.Sprintf("%dms", item.LatencyMS), banner)
	}
	if len(rows) == 0 {
		fmt.Println("(no open ports above the selected risk level)")
	}
}

func renderCSV(rows []row) {
	writer := csv.NewWriter(os.Stdout)
	_ = writer.Write([]string{"host", "port", "risk", "latency_ms", "banner"})
	for _, item := range rows {
		_ = writer.Write([]string{
			item.Host,
			fmt.Sprintf("%d", item.Port),
			string(item.Risk),
			fmt.Sprintf("%d", item.LatencyMS),
			item.Banner,
		})
	}
	writer.Flush()
	fail(writer.Error())
}
