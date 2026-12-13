package fingerprint

import "testing"

// Legacy fingerprints are stored; PRAGMA must normalise exactly as v1.17.
func TestLegacyPragmaStable(t *testing.T) {
	cases := map[string]string{
		"PRAGMA table_info('customers')": "PRAGMA table_info(customers)",
		"PRAGMA x = 1e3":                 "PRAGMA x = '1e3'",
		"PRAGMA x = 0x10":                "PRAGMA x = '0x10'",
		"PRAGMA cache_size = 5":          "PRAGMA cache_size = 5",
		"PRAGMA journal_mode = WAL":      "PRAGMA journal_mode = WAL",
	}
	for in, want := range cases {
		for _, d := range []string{"", "sqlite"} {
			opts := Options{Mode: ModeLegacy}
			if d != "" {
				opts.Dialect = "sqlite"
			}
			got, err := NormalizeWithOptions(in, opts)
			if err != nil {
				t.Fatalf("%q (%s): %v", in, d, err)
			}
			if got != want {
				t.Errorf("%q (%s): got %q want %q", in, d, got, want)
			}
		}
	}
}
