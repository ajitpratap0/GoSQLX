-- One statement on each line; see loadCases in cases.go for the format.
SELECT NVL(dept, 'none') FROM users ORDER BY id
= SELECT COALESCE(dept,'none') FROM users ORDER BY id
SELECT GETDATE() IS NULL
= SELECT false
SELECT DATEADD(day, 7, ordered_on) FROM orders ORDER BY id
= SELECT ordered_on+7 FROM orders ORDER BY id
SELECT DATEDIFF(day, '2026-01-01', ordered_on) FROM orders ORDER BY id
= SELECT ordered_on-date '2026-01-01' FROM orders ORDER BY id
SELECT LISTAGG(name, ',') WITHIN GROUP (ORDER BY id) FROM users
= SELECT string_agg(name, ',' order by id) FROM users
SELECT CONCAT(name, dept) FROM users ORDER BY id
= SELECT name||dept FROM users ORDER BY id
SELECT a / b FROM nums ORDER BY k
= SELECT a/b FROM nums ORDER BY k
SELECT LEN(name), CHARINDEX('a', name) FROM users ORDER BY id
= SELECT length(name), position('a' in name) FROM users ORDER BY id
SELECT TOP 2 id FROM users ORDER BY id
= SELECT id FROM users ORDER BY id LIMIT 2
SELECT STDDEV(salary), VARIANCE(salary) FROM users
= SELECT stddev_samp(salary), var_samp(salary) FROM users
SELECT LOG(100), LN(1)
= SELECT 2, 0
SELECT id FROM users ORDER BY salary DESC, id
= SELECT id FROM users ORDER BY salary DESC, id
SELECT REGEXP_REPLACE(name, '[a-z]', '') FROM users ORDER BY id
= SELECT regexp_replace(name,'[a-z]','','g') FROM users ORDER BY id
