- `optimize`, `lint` and `format` no longer slow down sharply on long `OR`
  conditions. `optimize` took 15 seconds for 2,000 conditions on one column
  (OPT-006), and `lint` and `format` also grew with the square of the length.
- Lint rule L021 (`OR` instead of `IN`) reports each `OR` chain once. It used to
  repeat the finding for every `OR` after the second.
- The OPT-007 explanation of `optimize` shows `%` once instead of `%%`.
