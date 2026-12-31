SELECT * FROM read_csv('f.csv', header = true)
SELECT f(header = true) FROM f(g(header = true), (a = b))
SELECT * FROM a, b JOIN c ON b.id = c.id
