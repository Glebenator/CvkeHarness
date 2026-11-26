package secrets

import "testing"

func TestFoldName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"id_rsa", "id_rsa"}, {"ID_RSA", "id_rsa"},
		{"id_rſa", "id_rsa"},                      // long s
		{".pgpaßs", ".pgpasss"},                   // sharp s folds to ss
		{"ẞ", "ss"},                               // capital sharp s
		{"Key", "key"},                            // Kelvin sign
		{"Ångstrom", "ångstrom"},                  // Angstrom sign
		{".git-credentialﬆ", ".git-credentialst"}, // st ligature
		{"ﬅ", "st"}, {"ﬀﬁﬂﬃﬄ", "fffiflffiffl"},
		{"．ｓｓｈ", ".ssh"}, // fullwidth
		{"é", "é"},      // NFD composes
		{"café", "café"},
	} {
		if got := FoldName(tc.in); got != tc.want {
			t.Errorf("FoldName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPathKeyCanonicalisesMacOSAliases(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/System/Volumes/Data/Users/alice/Library/Keychains", "/users/alice/library/keychains"},
		{"/system/volumes/data", "/"},
		{"/System/Volumes/Data/private/etc/sudoers", "/etc/sudoers"},
		{"/private/var/run/docker.sock", "/var/run/docker.sock"},
		{"/private/tmp/x", "/tmp/x"},
		{"/private/etc", "/etc"},
		{"/PRIVATE/ETC/shadow", "/etc/shadow"},
		{"/private/home/x", "/private/home/x"},
		{"/System/Volumes/Preboot/x", "/system/volumes/preboot/x"},
		{"/System/Volumes/Datax/y", "/system/volumes/datax/y"},
		{"relative/private/etc", "relative/private/etc"},
	} {
		if got := PathKey(tc.in); got != tc.want {
			t.Errorf("PathKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestConfusable(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"id_rsa", false}, {"README.md", false}, {"café", false}, {"日本", false},
		{"id_rſa", true}, {"straße", true}, {"K", true}, {"ﬁle", true},
		{"CAFÉ", true}, {"café", true}, {"ａ", true},
	} {
		if got := Confusable(tc.in); got != tc.want {
			t.Errorf("Confusable(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
