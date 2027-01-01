- Parsing does 2 to 3% less work on SQL Server and Oracle scripts, and less in every dialect: names are screened by
  length and first and last letter before they are compared with the keywords, and the check for `U&"..."` names no
  longer loads the word record of every token.
