- `ast.FunctionExtras.Tail` moved into the embedded `ast.JSONClauses`. Reading
  `call.Extras.Tail` still works; a composite literal that sets it must write
  `ast.FunctionExtras{JSONClauses: ast.JSONClauses{Tail: ...}}`.
- `ast.ConstraintUsingIndex`, `ast.DescribeStatement`, `ast.ExplainStatement` and
  `ast.SetVariableStatement` hold slices now, so they can no longer be compared
  with `==` or used as map keys.
- Some clauses that were text or a generic node are typed nodes. `FORMAT JSON`
  is an `*ast.JSONFormat` instead of an `*ast.KeywordArgument`, and SQL Server
  `SELECT total = x` is an `*ast.AliasedExpression` instead of a
  `*ast.BinaryExpression`.
