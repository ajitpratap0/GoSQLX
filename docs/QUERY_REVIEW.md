# Review SQL changes with GoSQLX

A service can read a renamed column while old instances fail. A query that
still resolves can return a NULL where Go expects a string. Use these six
experimental checks together to separate the two problems.

## Try a rolling deployment

From the repository root, build this revision and use the
[synthetic order service](../pkg/review/testdata/demo/). These examples
assume a POSIX shell and a writable temporary directory.

```sh
task build:cli
g=./build/gosqlx
d=pkg/review/testdata/demo
out=$(mktemp -d)

"$g" review rollout --base-schema "$d/base.sql" --head-schema "$d/head.sql" \
  --overlap-schema "$d/overlap.sql" --new "$d/new" "$d/old"
```

The demo checks eight query versions and reports three new or intermediate
breaks. Both readers work during the overlap. Both writers omit a required
column. Each query version contributes at most one break to the headline.

| Query version | Original | Overlap | Proposed |
| --- | --- | --- | --- |
| Old reader of `total` | Pass | Pass | Missing `total` |
| New reader of `amount` | Missing `amount` | Pass | Pass |
| Old insert | Pass | Missing required `amount` | Missing `total` |
| New insert | Missing `amount` | Missing required `total` | Pass |

The remaining four query versions bind successfully. Look for
`edits=join_type` on the change from INNER to LEFT JOIN.

## Find the Go consumer

```sh
"$g" review scan --schema "$d/base.sql" "$d/app.go"
```

In [app.go](../pkg/review/testdata/demo/app.go) destination two is a string.
An order without a receipt yields NULL there even though the receipt code
is declared NOT NULL. If those orders belong in the result, scan into
`sql.NullString` and handle `Valid == false`. Otherwise review the join
requirement. Filtering out NULL also changes which rows appear.

The checker reports the query line, Scan line and one-based column ordinal.
It parses Go files individually using partial type information. It recognizes
constant SQL on known `database/sql` handles, direct `QueryRow` and
`QueryRowContext` scans and simple local bindings such as
`rows, err := db.Query(...)`. It never builds or runs the service.

| Finding | Meaning |
| --- | --- |
| `nullable` | A declared nullable column or LEFT JOIN can expose a scalar to NULL. A matching `IS NOT NULL` conjunct can remove that exposure. |
| `arity` | The numbers of explicit outputs and destinations differ. |
| `type` | A narrow conversion risk such as a timestamp into a number or an integer into `sql.NullTime`. Driver behavior varies. |
| `order` | Unique names suggest a same-type permutation. Review the first displacement. This is a heuristic. |
| `incomplete` | Recognized call with uncertain binding, dynamic SQL, unsupported scanner, expression, size limit or query shape. |

Unverified receivers and wrappers can be ignored. An empty list does not
establish coverage. Limits are 1 MiB of Go per file, 64 KiB per query and
1 MiB of distinct query text per file.

## Keep the failing row as a test

```sh
"$g" review witness --schema "$d/base.sql" "$d/old/receipt.sql" "$d/new/receipt.sql"
"$g" review witness --schema "$d/base.sql" --go-test -o "$out/receipt_test.go" \
  "$d/old/receipt.sql" "$d/new/receipt.sql"
go test -race -v "$out/receipt_test.go"
```

The test checks unordered results, including duplicate counts and NULLs.
It asserts that the missing receipt for order 2 fails a string scan and
succeeds with a nullable destination. The test passes when it reproduces
the difference. Keep the desired assertion and connect it to your
application query to guard future changes. The generated code contains
frozen statements. Each file is standalone, in package `witness_test`,
and uses the module's `modernc.org/sqlite` dependency. Run files separately
or give their helpers and tests unique names.

Try the two `status.sql` files instead. Both select one row. The original
selects order 1 and the candidate selects order 2. Their fingerprints match.

Only `witness` runs SQL. It constructs fresh statements and synthetic tables
in separate in-memory SQLite databases with a two-second context per execution.
The supported inputs are single ASCII SELECTs of at most 1,024 bytes each.
Use a simple literal comparison on one table or an explicit INNER to LEFT
equijoin with two aliases and one direct output per side. Extra statements,
comments, functions and parameters are rejected. The catalog verifies names.
Synthetic rows, SQLite affinities and omitted constraints or collations may
differ from your real engine. An unsuccessful search is inconclusive.

## Check a total and preview a rename

```sh
"$g" review metric --schema "$d/base.sql" --grain o.id "$d/metric.sql"
"$g" review rename --schema "$d/base.sql" --table orders --from total --to amount \
  "$d/old/read.sql"
```

`metric` checks whether a parent can contribute more than once to SUM. Two
orders worth 100 each have two and one matching items in the illustration.
The joined sum is 300, the sum once per matching parent is 200 and summing
distinct amounts yields 100. The [SQLite test](../pkg/review/metric/example_test.go)
checks all three. Declare a non-null primary or unique key, with commas for
a composite key. The checker accepts one unfiltered INNER or LEFT join on
matching integer types covering the left key. A complete unique key on the
right limits multiplicity. It cannot prove every parent has a match.

`rename` previews `SELECT id, amount AS total FROM orders;`. It binds the
references, edits verified spans and checks the candidate against a copy of
the renamed catalog. Strings, comments and explicit aliases stay intact.
Unsupported statements, ambiguous names, quoted identifiers or affected
computed projections without an alias prevent a preview for the entire file.
Review every file's state before applying edits. Valid queries against an
already renamed snapshot stay unchanged. The command never applies a migration.

## Rank checks with local counts

```sh
"$g" review workload "$d/old" -o "$out/counts.json"
"$g" review rollout --base-schema "$d/base.sql" --head-schema "$d/head.sql" \
  --overlap-schema "$d/overlap.sql" --new "$d/new" --workload "$out/counts.json" \
  -f json -o "$out/report.json" "$d/old"
```

Each observed statement contributes one count. For execution frequencies,
use repeated observations or call `Manifest.Add(query, count)` from your own
collector. The opt-in manifest contains only the canonical dialect, fingerprint
version and digest counts. The default is v2. Use `--fold` for v3. Matching
requires the same dialect. Protect the manifest as sensitive metadata because
someone with a known query can look up its count.

A single matching candidate gets its count. An observed shape shared by
several candidates is `ambiguous`. A missing observation is `unmatched`
and a failed fingerprint is `unavailable`. Those three states receive no
count for ranking. The two status queries demonstrate ambiguity. All
queries are checked regardless of rank.

## Rollout contract and CI

- Supply trustworthy CREATE TABLE snapshots with explicit columns, plain
  unquoted names, simple keys and literal defaults. Use `--default-schema app`
  with multiple schemas. Unqualified definitions use the catalog's `default`
  schema. A missing table in the selected schema cannot fall through to
  another schema. Unsupported snapshots fail input validation. GoSQLX cannot
  check snapshot freshness or replay migrations.
- Supply a file or folder per revision. Omit `--new` for a schema-only review.
  Pair by relative file name and statement ordinal. Keep positions stable.
  Identical statements at a shared position are checked once. Moving a
  query can produce separate old and new entries.
- Read checks use scoped validation and dependency tracing for simple SELECTs.
  JSON separates output, JOIN ON and WHERE inputs. Direct column metadata
  describes the source before joins and filters. INSERT checks cover explicit
  columns, literal VALUES, arity, required omissions and explicit NULLs.
  Verify coercion, backfills, triggers, foreign keys and timing separately.
- Each cell is `ok`, `broken` or `incomplete`. Stars, nested scopes and
  nonliteral writes can be incomplete. A possible session or schema change
  makes subsequent statements in the script uncertain. The `edits` field
  gives syntax hints. An `unchanged` schema result can accompany a changed
  predicate, projection or join.
- The default is advisory. `--fail-on-break` fails for `new_break` and
  `overlap_break` after writing the report. A new query that requires the
  new schema is `requires_schema`. Other statuses include `pre_existing`,
  `resolved`, `changed_binding`, `changed_column` and `incomplete`.
  Use `--strict` to require all combinations to pass with stable bindings
  and source column metadata. Input and I/O errors always fail. See the
  [optional composite Action](../actions/review/README.md).
- Rollout defaults to a text summary. Use `-f json` for report version 1.
  Other commands write JSON unless exporting a Go test. Use `-o` for a
  separate output path. The CLI rejects output symlinks and replaces prior
  regular reports using a private temporary file in the same directory.
  Reports can contain private names, SQL and literals.
  Discovery is recursive for `.sql` or `.go`. Avoid symlinks. The CLI limits
  reads to 1,000 files and 32 MiB per invocation, subject to the configured
  per-file limit. Rollout accepts at most 10,000 query versions.

## Go entry points

The [review package](../pkg/review/) exports `LoadSnapshot` and
`Compare(Input)`. Pass maps of stable paths to SQL scripts as `Old` and
`New`, and keep borrowed catalogs read-only. The subpackages expose
`scan.Check`, `witness.Generate`, `metric.Check`, `rename.Preview` and
`workload.New`. No service or database credentials are required.
