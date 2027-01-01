- `ast.DescribeStatement` and `ast.ExplainStatement` hold slices now, so values of
  these types can no longer be compared with `==` or used as map keys. Compare
  the pointers, or the text from `SQL()`.
