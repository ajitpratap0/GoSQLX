- `transpiler.Transpile` no longer reads the whole script again for every
  statement in it, so its prefilters cost time linear in the script length.
