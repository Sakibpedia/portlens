package risk

import "testing"

func TestScoreByPort(t *testing.T) {
	tests := []struct {
		port int
		want Level
	}{
		{22, Medium},
		{23, High},
		{80, Low},
		{443, Low},
		{3306, High},
		{6379, High},
		{8080, Medium},
		{27017, High},
	}
	for _, tt := range tests {
		if got := Score(tt.port, ""); got != tt.want {
			t.Errorf("Score(%d) = %q, want %q", tt.port, got, tt.want)
		}
	}
}

func TestScoreByBanner(t *testing.T) {
	tests := []struct {
		port   int
		banner string
		want   Level
	}{
		{9999, "Redis server v=7.2", High},
		{9999, "220 nginx 1.25", Medium},
		{80, "Apache/2.4.57", Medium}, // 80 is Low by port, promoted by banner
		{3306, "Apache", High},        // port wins over a weaker banner hint
		{9999, "", Low},
	}
	for _, tt := range tests {
		if got := Score(tt.port, tt.banner); got != tt.want {
			t.Errorf("Score(%d, %q) = %q, want %q", tt.port, tt.banner, got, tt.want)
		}
	}
}

func TestRankOrdering(t *testing.T) {
	if !(Rank(Low) < Rank(Medium) && Rank(Medium) < Rank(High)) {
		t.Fatal("risk levels are not ordered")
	}
	if Rank(Level("unknown")) != -1 {
		t.Fatal("unknown levels should rank below low")
	}
}
