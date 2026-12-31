- Error messages no longer show credentials. They quote the source lines around an error, so an unclosed
  quote in `CREATE USER u IDENTIFIED BY 'pw` put the password into every log of the error. Literals after a
  credential word (`PASSWORD`, `IDENTIFIED BY`, `SECRET`, `CREDENTIALS`, access keys, tokens), URL passwords
  and the arguments of calls such as `mysql(...)` and `s3(...)` now appear as asterisks. This also covers
  refusals of the transpiler, which quote part of the statement. A misspelt credential word is not recognized.
- Messages of `pkg/schema` that name a missing table mask the login and signature of a URL used as a table name.
- `gosqlx lint` and `linter.FormatViolation` mask credentials in the line they show, which CI logs keep.
  That includes a password on the line below its `IDENTIFIED BY`. `Violation.Line` stays unmasked. The new `FileResult.FormatViolations`
  uses the whole text to tell what is a credential; `FormatViolation` sees one line, so it hides every string
  that starts a line after the first.
- `gosqlx format` names the position of a literal or comment that it would change, not its text, and security
  scan findings mask credentials in the SQL they quote.
- The language server no longer writes the start of a malformed document notification, with the SQL in it,
  to its log file; it logs the size.
- `integrations/opentelemetry` no longer exports literals: `db.statement` holds the normalized SQL, and a
  failed parse is recorded by its error code and position. SQL with double quotes gets no
  `db.statement` and `db.sql.columns`, since MySQL reads them as strings; the new `InstrumentedParseWithDialect`
  keeps both.
