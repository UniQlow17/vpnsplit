package cli

import "testing"

func TestShouldElevateMenu(t *testing.T) {
	cases := []struct {
		privileged bool
		procs      int
		parent     string
		want       bool
	}{
		{true, 1, "explorer.exe", false},
		{false, 1, "cmd.exe", true},
		{false, 2, "explorer.exe", true},
		{false, 2, "Explorer.exe", true},
		{false, 2, "cmd.exe", false},
		{false, 2, "powershell.exe", false},
		{false, 0, "", false},
	}
	for _, c := range cases {
		if got := shouldElevateMenu(c.privileged, c.procs, c.parent); got != c.want {
			t.Errorf("privileged=%v procs=%d parent=%q: %v, want %v", c.privileged, c.procs, c.parent, got, c.want)
		}
	}
}
