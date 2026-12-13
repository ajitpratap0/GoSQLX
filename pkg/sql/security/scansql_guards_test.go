// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package security

import (
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// These are the verifier's mutation vocabulary, plus boundary and Unicode
// folding cases for the necessary-condition guards. Share them with fuzzing.
var scanSQLGuardSeeds = []string{
	" OR 1=1", " or a = A", " x=x ", "'a'='a'", " FROM url('http://x') ",
	" JOIN  s3 (", "from\tFile (", " $$ x $$ ", " $1 ", "$tag$ y $tag$", " WHERE id=id",
	"ſ=s", "k = K", ";DROP TABLE x", " -- ", " UNION SELECT NULL,NULL ", "$", "$$",
	"a.b=a.b", " from remote\v(", " FROM mysql (", "from redis(", " FROM s3Cluster (",
	"FROM poſtgresql(", "JOIN ſqlite(", "FROM executable(K)", "s=ſ", "K=k",
	"a$$ OR 1=1 $$", "$1 OR 1=1", "$tag$ OR 1=1 $tag$", "\xffa=a",
}

func loadScanSQLFiles(t testing.TB, root string) []string {
	t.Helper()
	var inputs []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".sql") {
			return nil
		}
		data, err := os.ReadFile(path) // #nosec G304 -- repository test corpus
		if err != nil {
			return err
		}
		inputs = append(inputs, string(data))
		return nil
	})
	if err != nil {
		t.Fatalf("load SQL corpus %s: %v", root, err)
	}
	if len(inputs) == 0 {
		t.Fatalf("no SQL files in %s", root)
	}
	return inputs
}

func scanSQLStatements(files []string) []string {
	var statements []string
	for _, file := range files {
		for statement := range strings.SplitSeq(file, ";\n") {
			if statement = strings.TrimSpace(statement); statement != "" {
				statements = append(statements, statement)
			}
		}
	}
	return statements
}

// TestScanSQLGuardsEquivalence is the seeded differential harness proving the
// literal prefilters never change findings: scanSQL with and without them.
// Compare entire results (including every finding field and order), rather than
// only detection counts. Race/short runs retain every corpus and Unicode case,
// plus the first 20k random cases; ordinary runs cover the full 200k set.
func TestScanSQLGuardsEquivalence(t *testing.T) {
	// Shared by the parallel subtests below; ScanSQL is safe for concurrent use.
	scanner := NewScanner()
	check := func(t *testing.T, sql string) {
		t.Helper()
		got, want := scanner.ScanSQL(sql), scanner.scanSQL(sql, false)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("ScanSQL guard mismatch for %q:\n got: %+v\nwant: %+v", sql, got, want)
		}
	}
	// Each subtest owns a fixed-seed rng, so every input stays deterministic
	// while the subtests run in parallel (this sweep dominates the package's
	// race-test time).
	mutator := func(rng *rand.Rand) func(string) string {
		return func(sql string) string {
			for n := 1 + rng.IntN(3); n > 0; n-- {
				at := rng.IntN(len(sql) + 1)
				sql = sql[:at] + scanSQLGuardSeeds[rng.IntN(len(scanSQLGuardSeeds))] + sql[at:]
			}
			return sql
		}
	}
	const shards = 4
	root := filepath.Join("..", "..", "..", "testdata")
	for seed, name := range []string{"realworld", "corpus"} {
		files := loadScanSQLFiles(t, filepath.Join(root, name))
		statements := scanSQLStatements(files)
		for shard := range shards {
			t.Run(name+"/"+strconv.Itoa(shard), func(t *testing.T) {
				t.Parallel()
				pcgSeed := uint64(7 + seed*shards + shard)
				mutate := mutator(rand.New(rand.NewPCG(pcgSeed, pcgSeed)))
				for i := shard; i < len(files); i += shards {
					check(t, files[i])
					check(t, mutate(files[i]))
				}
				for i := shard; i < len(statements); i += shards {
					check(t, statements[i])
					if i%3 == 0 {
						for range 4 {
							check(t, mutate(statements[i]))
						}
					}
				}
			})
		}
	}
	t.Run("seeds", func(t *testing.T) {
		t.Parallel()
		for _, sql := range scanSQLGuardSeeds {
			check(t, sql)
		}
	})
	alphabet := []string{"a", "B", "x", "1", "=", " ", "\t", "$", "(", ")", "'", "url", "FROM ", "s3", " JOIN ", "$$", "_", ".", "ſ", "K", "--", ";"}
	randomCases := 200000
	if testing.Short() || raceEnabled {
		randomCases = 20000
	}
	t.Logf("checking %d seeded random/mutated inputs plus all corpus and seed cases", randomCases)
	for shard := range shards {
		t.Run("random/"+strconv.Itoa(shard), func(t *testing.T) {
			t.Parallel()
			pcgSeed := uint64(100 + shard)
			rng := rand.New(rand.NewPCG(pcgSeed, pcgSeed))
			mutate := mutator(rng)
			for i := shard; i < randomCases; i += shards {
				var sql strings.Builder
				for n := rng.IntN(14); n > 0; n-- {
					sql.WriteString(alphabet[rng.IntN(len(alphabet))])
				}
				input := sql.String()
				// Include both random inputs and mutations throughout the seeded sample.
				if i%4 == 0 {
					input = mutate(input)
				}
				check(t, input)
			}
		})
	}
}
