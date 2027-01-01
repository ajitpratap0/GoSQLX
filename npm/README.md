# GoSQLX for JavaScript

GoSQLX runs its SQL parser and tools in WebAssembly. It works in Node.js 20+
and modern browsers with ES modules and WebAssembly. The package includes the
WASM binary and its Go runtime shim. Installing and running it requires no Go
toolchain.

```sh
npm install gosqlx
```

```js
import { load } from 'gosqlx';

const sql = await load();
console.log(sql.format('select 1', { dialect: 'postgresql' })); // SELECT 1
```

## API

`load()` initializes the bundled WASM. Concurrent calls share the same
initialization, and subsequent calls return the same instance. The methods on
that instance are synchronous.

| Method | Result |
| --- | --- |
| `parse(sql, { dialect }?)` | AST JSON v1 with its original keys, including `node_type` and `Statements`. |
| `validate(sql, { dialect }?)` | A `valid` verdict, `uncheckedStatements`, and an `error` for invalid SQL. |
| `format(sql, { dialect }?)` | The formatted SQL, a string. |
| `lint(sql, { dialect }?)` | `passed`, `violations`, severity counts, and `parseError` if the SQL cannot be parsed. |
| `analyze(sql, { dialect }?)` | `security` and `optimization` reports. |
| `highlight(sql, { dialect }?)` | `{ spans }` with zero-based, end-exclusive UTF-16 offsets and a category for each span. Invalid SQL is highlighted too. |
| `transpile(sql, { from, to })` | The SQL translated from the source to the target dialect, a string. Both options are required. |
| `optimize(sql, { dialect }?)` | Optimizer advice: `score` (100 is best), `complexity` and `suggestions`. |
| `checkSchema(sql, { schema, dialect })` | `valid` and `issues`: tables and columns that the `CREATE TABLE` statements in `schema` do not have. |
| `lineage(sql, { schema, dialect })` | The table columns behind each result column of a `SELECT`: `complete`, `outputs` and `issues`. |

Dialect names and aliases are matched case-insensitively. Omitting `dialect`
uses the GoSQLX default. Every method throws `GoSQLXError` for an unknown
dialect. For invalid SQL, `validate` and `lint` report the error in their
results. The other methods except `highlight` throw `GoSQLXError`, with one-based
`line` and `column` when GoSQLX provides them. The error's `source` is `"sql"`,
`"schema"` or `"dialect"`, the input that it is about. All methods require a string SQL argument
and throw `TypeError` for other values.

## Schema check and lineage

```js
const schema = 'CREATE TABLE users (id INT, name TEXT)';
sql.checkSchema('SELECT nme FROM users', { schema }).issues[0].message;
// column "nme" does not exist in any referenced table
sql.lineage('SELECT name AS n FROM users', { schema }).outputs[0].inputs;
// [{ schema: 'default', table: 'users', column: 'name' }]
```

`lineage` follows `WITH` queries, subqueries, `UNION` and wildcards. Columns that
only choose rows, as in `WHERE` and `ON`, are not listed.
Check `complete` before you use a lineage report, and `resolved` before you use
the `inputs` of an output.

`checkSchema` does not notice a name in the wrong letter case, or a wrong source
column in `INSERT ... SELECT` and `UPDATE ... SET`. An ambiguous column is a
warning, so `valid` stays true: read `issues` too.

## Browser assets and custom WASM sources

With a bundler that handles `new URL(..., import.meta.url)` assets, use the
same import and `load()` call as in Node.js. When serving ES modules directly,
map `gosqlx` to the package's `index.js` and serve the adjacent `dist/`
directory over HTTPS or localhost.

To host the binary elsewhere, pass an explicit URL on the first call. The
binary is available at the `gosqlx/gosqlx.wasm` package subpath.

```js
const sql = await load({ wasm: new URL('/assets/gosqlx.wasm', location.href) });
```

The `wasm` option also accepts a URL string, a `Response`, an
`ArrayBuffer`, or a compiled `WebAssembly.Module`. Use a binary built with the
same Go toolchain as the package's runtime shim.

## Build from source

With the repository's Go toolchain and Node.js 20+ installed, run these commands
from the repository root.

```sh
npm --prefix npm run build
npm --prefix npm test
cd npm
npm pack
```
