- Read SQL files that hold Jinja, such as dbt models. Turn it on with `--jinja` on
  `validate`, `format`, `lint` and `watch`, or with `validate.jinja` in
  `.gosqlx.yml`. Every `{{ }}`, `{% %}` and `{# #}` is written back as it was, and
  formatting refuses a file when it cannot do that. The template is not run.
  - In Go: `gosqlx.WithJinja()` and `FormatOptions.Jinja`.
  - `lint --auto-fix` leaves out a correction that would move SQL across a
    construct and makes the others. In Go: `linter.Linter.FixAccepted`.
