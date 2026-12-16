package main

import "testing"

func TestPathModeFlag(t *testing.T) {
	for _, ok := range [][2]string{{"", ""}, {"relay", ""}, {"direct", ""}, {"direct", "192.168.1.118:51900"}} {
		if err := checkPathMode(ok[0], ok[1]); err != nil {
			t.Errorf("%q %q: %v", ok[0], ok[1], err)
		}
	}
	for _, bad := range [][2]string{{"stun", ""}, {"relay", "192.168.1.118:51900"}} {
		if checkPathMode(bad[0], bad[1]) == nil {
			t.Errorf("%q %q accepted", bad[0], bad[1])
		}
	}
}
