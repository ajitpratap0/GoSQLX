- The CLI applies `validate.security.max_file_size` from `.gosqlx.yml` to every SQL file it
  reads. Before, the setting was accepted but the limit was always 10 MB.
  - It covers `validate`, `format`, `parse`, `analyze`, `lint` (also `-r`, `--auto-fix` and
    `--security`), `highlight`, `transpile`, `optimize`, `watch` and `action`.
  - It can lower the limit but not raise it above 10 MB, the most the tokenizer accepts.
  - Inline SQL and stdin keep their fixed 10 MB limit.
  - Reading stops at the limit, so a file that grows after the size check is rejected.
