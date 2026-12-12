package main

import "testing"

func TestNormalizeArgs(t *testing.T) {
	exe := "/data/data/com.termux/files/usr/bin/prog"
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"bare linker-shifted", []string{"/system/bin/linker64", exe}, []string{exe}},
		{"linker-shifted with args", []string{"/system/bin/linker64", exe, "--server", "http://x", "doctor"}, []string{exe, "--server", "http://x", "doctor"}},
		{"dup path bare", []string{exe, exe}, []string{exe}},
		{"dup path with args", []string{exe, exe, "doctor"}, []string{exe, "doctor"}},
		{"normal bare", []string{exe}, []string{exe}},
		{"normal with subcommand", []string{exe, "doctor"}, []string{exe, "doctor"}},
		{"normal with flags", []string{exe, "--help"}, []string{exe, "--help"}},
		{"other arg untouched", []string{exe, "someone"}, []string{exe, "someone"}},
		{"dup path different prefix (data/user vs data/data)", []string{exe, "/data/user/0/com.termux/files/usr/bin/prog"}, []string{exe}},
		{"dup path different prefix with args", []string{exe, "/data/user/0/com.termux/files/usr/bin/prog", "doctor"}, []string{exe, "doctor"}},
		{"timeout-shifted bare argv0 + fullpath arg1", []string{"prog", "/data/data/com.termux/files/usr/bin/prog"}, []string{"prog"}},
		{"timeout-shifted with args", []string{"prog", "/data/data/com.termux/files/usr/bin/prog", "--server", "http://x"}, []string{"prog", "--server", "http://x"}},
		{"empty-ish", []string{exe}, []string{exe}},
	}
	for _, tc := range cases {
		got := normalizeArgs(tc.in, exe)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
			}
		}
	}
}
