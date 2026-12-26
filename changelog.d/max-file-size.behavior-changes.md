- A negative `validate.security.max_file_size` is a configuration error. `0` means the 10 MB
  default.
- `highlight`, `transpile`, `optimize`, `watch` and `action` load `.gosqlx.yml` for the file size
  limit when they read files, so an invalid configuration file is now an error for them too.
- `lint -r` and `action` reject files over the limit (10 MB by default) before reading them.
- `lint --security` fails when it cannot read a file again for the scan. Before, it skipped the file.
