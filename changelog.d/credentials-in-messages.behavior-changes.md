- `Normalize`, `NormalizeWithOptions` and `Fingerprint` redact an Oracle password written as a name:
  `IDENTIFIED BY pw REPLACE old` becomes `IDENTIFIED BY ? REPLACE ?`. Stored fingerprints of such statements
  change; other statements keep theirs. The legacy mode is unchanged.
- They also redact the hash in MySQL's `IDENTIFIED WITH plugin AS 'hash'`, which was taken for an alias, and the
  value of SQLCipher's `PRAGMA key` and `PRAGMA rekey` in double quotes or as a name.
- They mask the login and signature of a URL used as a table name (`FROM "https://host/file?sig=..."`).
- They redact the string of Redshift's `CREDENTIALS AS '...'`, and Oracle's further passwords: the list in
  `GRANT CONNECT TO a, b IDENTIFIED BY x, y`, the new one in `ALTER KEYSTORE PASSWORD IDENTIFIED BY x SET y` and
  `CONNECT u/x`.
