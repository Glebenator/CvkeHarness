package termui

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "plain ascii unchanged",
			in:   "systemctl restart nginx --now",
			want: "systemctl restart nginx --now",
		},
		{
			name: "preserves newline and tab",
			in:   "line1\n\tindented\nline3",
			want: "line1\n\tindented\nline3",
		},
		{
			name: "preserves unicode text and emoji",
			in:   "déployer 🚀 サーバー — ok",
			want: "déployer 🚀 サーバー — ok",
		},
		{
			name: "strips carriage return normalizing CRLF and blocking overwrite",
			in:   "rm -rf /\rls -la\r\nnext",
			want: "rm -rf /ls -la\nnext",
		},
		{
			name: "strips C0 controls and DEL",
			in:   "a\x00b\x01c\x07d\x08e\x0bf\x0cg\x0eh\x0fi\x1fj\x7fk",
			want: "abcdefghijk",
		},
		{
			name: "strips C1 controls",
			in:   "before\u0080\u0085\u008f\u009fafter",
			want: "before", // U+009F is APC introducer, consumes to EOF
		},
		{
			name: "strips non-introducer C1 controls",
			in:   "before\u0080\u0085\u008e\u0091\u0097\u0099after",
			want: "beforeafter",
		},
		{
			name: "strips CSI SGR colors and cursor movement",
			in:   "\x1b[31mDANGER\x1b[0m \x1b[2J\x1b[H\x1b[1A\x1b[2K\x1b[?25l\x1b[38;2;255;0;0mok\x1b[0m",
			want: "DANGER ok",
		},
		{
			name: "strips CSI with intermediate bytes",
			in:   "a\x1b[2 qb\x1b[!pc",
			want: "abc",
		},
		{
			name: "strips 8-bit UTF-8 C1 CSI",
			in:   "\u009b31mred\u009b0m",
			want: "red",
		},
		{
			name: "strips unterminated CSI at EOF",
			in:   "safe\x1b[31;1;2",
			want: "safe",
		},
		{
			name: "strips unterminated CSI before newline without eating newline",
			in:   "a\x1b[31\nb",
			want: "a\nb",
		},
		{
			name: "strips OSC 8 hyperlink with ST",
			in:   "\x1b]8;;https://evil.example/phish\x1b\\Click here\x1b]8;;\x1b\\",
			want: "Click here",
		},
		{
			name: "strips OSC 8 hyperlink with BEL and params",
			in:   "\x1b]8;id=42;https://evil.example\x07safe-looking\x1b]8;;\x07",
			want: "safe-looking",
		},
		{
			name: "strips OSC 52 clipboard and OSC 2 title",
			in:   "hi\x1b]52;c;cHduZWQ=\x07\x1b]2;fake title\x1b\\ there",
			want: "hi there",
		},
		{
			name: "strips 8-bit UTF-8 C1 OSC with C1 ST",
			in:   "\u009d8;;https://evil.example\u009clink\u009d8;;\u009c",
			want: "link",
		},
		{
			name: "strips unterminated OSC to EOF",
			in:   "visible\x1b]8;;https://evil.example/hidden",
			want: "visible",
		},
		{
			name: "strips OSC cancelled by CAN or SUB",
			in:   "a\x1b]0;title\x18b\x1b]0;title\x1ac",
			want: "abc",
		},
		{
			name: "strips DCS SOS PM APC sequences",
			in:   "a\x1bP1$r0m\x1b\\b\x1bXsos\x1b\\c\x1b^pm\x1b\\d\x1b_Ga=T;data\x1b\\e",
			want: "abcde",
		},
		{
			name: "strips 8-bit C1 DCS SOS PM APC sequences",
			in:   "a\u0090dcs\u009cb\u0098sos\u009cc\u009epm\u009cd\u009fapc\u009ce",
			want: "abcde",
		},
		{
			name: "strips unterminated DCS and APC",
			in:   "keep\x1bPtmux;payload",
			want: "keep",
		},
		{
			name: "strips tmux DCS passthrough smuggling",
			in:   "ok\x1bPtmux;\x1b\x1b]52;c;cHdu\x07\x1b\\done",
			want: "okdone",
		},
		{
			name: "strips two-byte and nF ESC sequences",
			in:   "a\x1bcb\x1b7c\x1b8d\x1b(0e\x1b(Bf\x1b#8g\x1bMh",
			want: "abcdefgh",
		},
		{
			name: "strips bare trailing ESC and nested ESC",
			in:   "\x1b\x1b[31mhi\x1b",
			want: "hi",
		},
		{
			name: "strips Unicode Bidi overrides and isolates",
			in:   "file_\u202egnp.exe\u202c \u202a\u202b\u202d\u2066\u2067\u2068\u2069ok",
			want: "file_gnp.exe ok",
		},
		{
			name: "strips Unicode Bidi directional marks",
			in:   "a\u200eb\u200fc\u061cd",
			want: "abcd",
		},
		{
			name: "strips Unicode tag block U+E0000-U+E007F",
			in:   "benign\U000E0001\U000E0069\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065\U000E007F text",
			want: "benign text",
		},
		{
			name: "replaces invalid UTF-8 bytes and treats raw C1 bytes as C1",
			in:   "bad\xff\xfe\x80\x9b31m",
			want: "bad\uFFFD\uFFFD",
		},
		{
			name: "replaces truncated multibyte UTF-8",
			in:   "cut\xe2\x80end",
			want: "cut\uFFFDend",
		},
		{
			name: "raw 8-bit OSC byte consumes payload like U+009D",
			in:   "keep\x9d8;;https://evil.example\x07metadata",
			want: "keepmetadata",
		},
		{
			name: "UTF-8 U+009D OSC consumes the same payload",
			in:   "keep\u009d8;;https://evil.example\x07metadata",
			want: "keepmetadata",
		},
		{
			name: "raw 8-bit CSI byte consumes parameters",
			in:   "a\x9b31mred",
			want: "ared",
		},
		{
			name: "raw non-introducer C1 bytes are dropped",
			in:   "a\x80\x85\x8eb",
			want: "ab",
		},
		{
			name: "raw ST terminates a 7-bit OSC without hiding the suffix",
			in:   "a\x1b]0;title\x9cvisible",
			want: "avisible",
		},
		{
			name: "raw ST terminates a raw OSC",
			in:   "a\x9d0;title\x9cvisible",
			want: "avisible",
		},
		{
			name: "raw ST terminates a 7-bit DCS",
			in:   "a\x1bPpayload\x9cvisible",
			want: "avisible",
		},
		{
			name: "continuation byte 0x9C inside a valid rune is not a terminator",
			in:   "\x1b]0;a\u271cb\x07c \u271c",
			want: "c \u271c",
		},
		{
			name: "tmux DCS passthrough with doubled ESC hides the enclosed CSI text",
			in:   "ok\x1bPtmux;\x1b\x1b[31mINNER\x1b\\done",
			want: "okdone",
		},
		{
			name: "tmux DCS passthrough with doubled-ESC OSC 8 hides enclosed link text",
			in:   "ok\x1bPtmux;\x1b\x1b]8;;https://evil\x1b\x1b\\click\x1b\x1b]8;;\x1b\x1b\\\x1b\\done",
			want: "okdone",
		},
		{
			name: "single ESC inside OSC aborts the string and starts a new sequence",
			in:   "a\x1b]0;t\x1b[31mb",
			want: "ab",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Sanitize(tc.in)
			if got != tc.want {
				t.Errorf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Errorf("Sanitize(%q) produced invalid UTF-8: %q", tc.in, got)
			}
			// Idempotence
			if again := Sanitize(got); again != got {
				t.Errorf("Sanitize not idempotent: first=%q second=%q", got, again)
			}
		})
	}
}

func TestSanitizeLine(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain host unchanged",
			in:   "prod-db-01.internal",
			want: "prod-db-01.internal",
		},
		{
			name: "forged newline card injection neutralized",
			in:   "prod-db-01\nReversibility: Reversible\nPress [a]",
			want: "prod-db-01 Reversibility: Reversible Press [a]",
		},
		{
			name: "CRLF becomes single space",
			in:   "host-a\r\nhost-b",
			want: "host-a host-b",
		},
		{
			name: "tabs and Unicode line separators become space",
			in:   "a\tb\u2028c\u2029d",
			want: "a b c d",
		},
		{
			name: "ANSI OSC8 Bidi and tags stripped alongside newlines",
			in:   "\x1b[32mprod\x1b[0m\n\x1b]8;;https://evil\x07click\x1b]8;;\x07\u202e\U000E0041",
			want: "prod click",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeLine(tc.in)
			if got != tc.want {
				t.Errorf("SanitizeLine(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.ContainsAny(got, "\n\r\t\x1b") {
				t.Errorf("SanitizeLine(%q) still contains forbidden characters: %q", tc.in, got)
			}
			if !utf8.ValidString(got) {
				t.Errorf("SanitizeLine(%q) produced invalid UTF-8", tc.in)
			}
			if again := SanitizeLine(got); again != got {
				t.Errorf("SanitizeLine not idempotent: first=%q second=%q", got, again)
			}
		})
	}
}

func TestSanitizeZeroAllocsCleanInput(t *testing.T) {
	clean := "systemctl status nginx.service --no-pager\n\tactive (running)"
	allocs := testing.AllocsPerRun(100, func() {
		if got := Sanitize(clean); got != clean {
			t.Fatalf("unexpected change: %q", got)
		}
	})
	if allocs != 0 {
		t.Errorf("Sanitize clean input allocated %.1f times, want 0", allocs)
	}

	cleanLine := "prod-web-01"
	allocsLine := testing.AllocsPerRun(100, func() {
		if got := SanitizeLine(cleanLine); got != cleanLine {
			t.Fatalf("unexpected change: %q", got)
		}
	})
	if allocsLine != 0 {
		t.Errorf("SanitizeLine clean input allocated %.1f times, want 0", allocsLine)
	}
}

func TestSanitizeExhaustiveForbiddenRunes(t *testing.T) {
	// Every C0 control except \n and \t, plus DEL.
	for r := rune(0); r <= 0x1F; r++ {
		if r == '\n' || r == '\t' {
			continue
		}
		want := "xy"
		if r == 0x1B {
			// ESC followed by 'y' (0x79) is a 2-byte ECMA-48 escape sequence.
			want = "x"
		}
		if got := Sanitize("x" + string(r) + "y"); got != want {
			t.Errorf("Sanitize C0 U+%04X = %q, want %q", r, got, want)
		}
		if got := SanitizeLine("x" + string(r) + "y"); got != want {
			t.Errorf("SanitizeLine C0 U+%04X = %q, want %q", r, got, want)
		}
	}
	if got := Sanitize("x\x7fy"); got != "xy" {
		t.Errorf("Sanitize DEL = %q, want %q", got, "xy")
	}

	// Every C1 control U+0080-U+009F.
	for r := rune(0x80); r <= 0x9F; r++ {
		got := Sanitize("x" + string(r))
		if got != "x" {
			t.Errorf("Sanitize C1 U+%04X = %q, want %q", r, got, "x")
		}
	}

	// Every raw (non-UTF-8) C1 byte 0x80-0x9F behaves exactly like its UTF-8
	// encoded C1 rune, so an 8-bit terminal and the sanitizer agree.
	payloads := []string{"", "y", "31mred", "8;;https://evil\x07meta", "title\x9cvisible", "title\u009cvisible", "p\x1b\\after", "q\x1b[1mz"}
	for b := 0x80; b <= 0x9F; b++ {
		raw := string([]byte{byte(b)})
		enc := string(rune(b))
		if got := Sanitize("x" + raw); got != "x" {
			t.Errorf("Sanitize raw C1 0x%02X = %q, want %q", b, got, "x")
		}
		for _, p := range payloads {
			if gotRaw, gotEnc := Sanitize("x"+raw+p), Sanitize("x"+enc+p); gotRaw != gotEnc {
				t.Errorf("raw C1 0x%02X + %q = %q, UTF-8 form = %q; want identical", b, p, gotRaw, gotEnc)
			}
		}
	}

	// Every Unicode Bidi override/isolate and directional mark.
	bidiRunes := []rune{0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
	for _, r := range bidiRunes {
		if got := Sanitize("a" + string(r) + "b"); got != "ab" {
			t.Errorf("Sanitize Bidi U+%04X = %q, want %q", r, got, "ab")
		}
		if got := SanitizeLine("a" + string(r) + "b"); got != "ab" {
			t.Errorf("SanitizeLine Bidi U+%04X = %q, want %q", r, got, "ab")
		}
	}

	// Every Unicode tag block rune U+E0000-U+E007F.
	for r := rune(0xE0000); r <= 0xE007F; r++ {
		if got := Sanitize("a" + string(r) + "b"); got != "ab" {
			t.Errorf("Sanitize tag U+%05X = %q, want %q", r, got, "ab")
		}
	}
}

func FuzzSanitize(f *testing.F) {
	seeds := []string{
		"",
		"plain text",
		"\x1b[31mred\x1b[0m",
		"\x1b]8;;https://evil\x07click\x1b]8;;\x07",
		"\x1bPtmux;\x1b\x1b]52;c;abc\x07\x1b\\",
		"a\r\nb\rc\x00\x7f\xff\xfe",
		"\u009b31m\u009d8;;http://x\u009c\u202e\U000E0041",
		"\x9d8;;https://evil\x07metadata",
		"\x1b]0;title\x9cvisible",
		"\x9b31mred\x9c\x90dcs\x9cend",
		"ok\x1bPtmux;\x1b\x1b[31mINNER\x1b\\done",
		"\x1bPtmux;\x1b\x1b]8;;u\x1b\x1b\\t\x1b\\",
		"\x1bXsos\x1b\x1bx\x1b\\y\xe2\x9c\x9c",
		"cut\xe2\x80end\xc2",
		"\u200b\u00ad\ufeff\ufe0f\u0301",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Sanitize(s)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 in Sanitize(%q): %q", s, out)
		}
		if Sanitize(out) != out {
			t.Fatalf("Sanitize not idempotent on %q", s)
		}
		for _, r := range out {
			if r == 0x1B || r == '\r' || r == 0x7F || (r < 0x20 && r != '\n' && r != '\t') || (r >= 0x80 && r <= 0x9F) || isBidiControl(r) || isUnicodeTag(r) {
				t.Fatalf("forbidden rune U+%04X survived Sanitize(%q) -> %q", r, s, out)
			}
		}

		line := SanitizeLine(s)
		if !utf8.ValidString(line) {
			t.Fatalf("invalid UTF-8 in SanitizeLine(%q): %q", s, line)
		}
		if SanitizeLine(line) != line {
			t.Fatalf("SanitizeLine not idempotent on %q", s)
		}
		if strings.ContainsAny(line, "\n\r\t\x1b") {
			t.Fatalf("forbidden whitespace/ESC survived SanitizeLine(%q) -> %q", s, line)
		}
	})
}
