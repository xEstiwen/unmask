package ioc

import "testing"

func TestShows(t *testing.T) {
	for _, tt := range []struct {
		text, value string
		want        bool
	}{
		{"get HTTP://a.example.com/x now", "http://a.example.com/x", true},
		{"http://a.example.com/x", "http://a.example.com", true},
		{"http://a.example.com/x", "a.example.com", true},
		{"http://a.example.com.b.example.net", "http://a.example.com", false},
		{"xa.example.com, a.example.com", "a.example.com", true},
		{"xa.example.com", "a.example.com", false},
		{"192.0.2.10", "192.0.2.1", false},
		{"hxxp://a.example.com", "http://a.example.com", false},
		{"", "a.example.com", false},
	} {
		if got := Shows(tt.text, tt.value); got != tt.want {
			t.Errorf("Shows(%q, %q) = %v", tt.text, tt.value, got)
		}
	}
}
