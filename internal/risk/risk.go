// Package risk assigns a triage level to a discovered open port.
package risk

import "strings"

// Level is a coarse triage label for an open port.
type Level string

const (
	Low    Level = "low"
	Medium Level = "medium"
	High   Level = "high"
)

func Rank(level Level) int {
	switch level {
	case Low:
		return 0
	case Medium:
		return 1
	case High:
		return 2
	default:
		return -1
	}
}

var portRisk = map[int]Level{
	21:    High,   // FTP — cleartext credentials
	23:    High,   // Telnet — cleartext everything
	445:   High,   // SMB
	1433:  High,   // MS SQL
	1521:  High,   // Oracle
	3306:  High,   // MySQL
	3389:  High,   // RDP
	5432:  High,   // PostgreSQL
	6379:  High,   // Redis
	27017: High,   // MongoDB
	9200:  High,   // Elasticsearch
	22:    Medium, // SSH — expected, but worth tracking
	25:    Medium, // SMTP
	110:   Medium, // POP3
	143:   Medium, // IMAP
	8080:  Medium, // HTTP alternate
	8000:  Medium, // HTTP alternate
}

// Score combines the port number with any banner that was collected.
func Score(port int, banner string) Level {
	level := portRisk[port]
	if level == "" {
		level = Low
	}

	lowered := strings.ToLower(banner)
	for _, marker := range []string{
		"redis", "mysql", "postgres", "mongodb", "elasticsearch",
		"jenkins", "docker", "kubernetes", "telnet", "ftp",
	} {
		if strings.Contains(lowered, marker) {
			return High
		}
	}
	for _, marker := range []string{"ssh", "smtp", "http", "nginx", "apache"} {
		if strings.Contains(lowered, marker) && level == Low {
			level = Medium
		}
	}
	return level
}
