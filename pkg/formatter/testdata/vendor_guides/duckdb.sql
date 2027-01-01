SELECT * FROM read_csv('f.csv', header = true)
SELECT f(header = true) FROM f(g(header = true), (a = b))
SELECT * FROM a, b JOIN c ON b.id = c.id
SELECT * FROM (a JOIN b USING (id)) j
SELECT x IS NULL::BOOLEAN FROM t
SELECT x IS NOT NULL::BOOLEAN FROM t
SELECT * FROM a JOIN b JOIN c ON b.id = c.id ON a.id = b.id
CREATE VIEW v WITH (a = 1) AS SELECT 1
CREATE OR REPLACE VIEW v (c) WITH ('format-version' = 2, enabled = true) AS SELECT 1
SELECT ARRAY_AGG(x ORDER BY ALL) FROM t
SELECT LIST(x ORDER BY ALL DESC NULLS FIRST), ARRAY_AGG(DISTINCT x ORDER BY ALL ASC NULLS LAST) FROM t
