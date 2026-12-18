package textutil

import "testing"

func TestMaskEmail(t *testing.T) {
	cases := map[string]string{
		"alice@mail.com": "a***@mail.com",
		"Bob@x.co.id":    "B***@x.co.id",
		"@mail.com":      "***",
		"tanpa-at":       "***",
		"":               "***",
		"émile@mail.com": "é***@mail.com",
	}
	for in, want := range cases {
		if got := MaskEmail(in); got != want {
			t.Errorf("MaskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapeLike(t *testing.T) {
	cases := map[string]string{"abc": "abc", "50%": `50\%`, "a_b": `a\_b`, `a\b`: `a\\b`, "%_%": `\%\_\%`}
	for in, want := range cases {
		if got := EscapeLike(in); got != want {
			t.Errorf("EscapeLike(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClamp(t *testing.T) {
	if Clamp(0, 1, 50, 20) != 20 || Clamp(-5, 1, 50, 20) != 20 || Clamp(999, 1, 50, 20) != 50 || Clamp(7, 1, 50, 20) != 7 {
		t.Error("Clamp salah")
	}
}
