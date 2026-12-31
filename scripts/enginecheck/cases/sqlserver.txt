-- One statement on each line; see loadCases in cases.go for the format.
SELECT TOP 2 id FROM users ORDER BY id
= SELECT id FROM users ORDER BY id LIMIT 2
SELECT ISNULL(dept, 'none') FROM users ORDER BY id
= SELECT COALESCE(dept,'none') FROM users ORDER BY id
SELECT name + '-' + dept FROM users ORDER BY id
= SELECT name||'-'||dept FROM users ORDER BY id
SELECT CONCAT(name, dept) FROM users ORDER BY id
= SELECT CONCAT(name,dept) FROM users ORDER BY id
SELECT LEN(name) FROM users ORDER BY id
= SELECT LENGTH(name) FROM users ORDER BY id
SELECT a / b FROM nums ORDER BY k
= SELECT a/b FROM nums ORDER BY k
SELECT YEAR(created_at), MONTH(created_at) FROM users ORDER BY id
= SELECT extract(year from created_at)::int, extract(month from created_at)::int FROM users ORDER BY id
SELECT DATEADD(day, 7, ordered_on) FROM orders ORDER BY id
= SELECT ordered_on+7 FROM orders ORDER BY id
SELECT DATEDIFF(day, '2026-01-01', ordered_on) FROM orders ORDER BY id
= SELECT ordered_on-date '2026-01-01' FROM orders ORDER BY id
SELECT id FROM orders ORDER BY id OFFSET 1 ROWS FETCH NEXT 2 ROWS ONLY
= SELECT id FROM orders ORDER BY id LIMIT 2 OFFSET 1
SELECT id FROM users ORDER BY salary DESC, id
= SELECT id FROM users ORDER BY salary DESC NULLS LAST, id
SELECT id FROM users ORDER BY dept, id
= SELECT id FROM users ORDER BY dept NULLS FIRST, id
SELECT IIF(id > 2, 'a', 'b') FROM users ORDER BY id
= SELECT case when id>2 then 'a' else 'b' end FROM users ORDER BY id
SELECT CONVERT(VARCHAR(10), id) FROM users ORDER BY id
= SELECT id::varchar FROM users ORDER BY id
SELECT CAST(salary AS INT) FROM users ORDER BY id
= SELECT trunc(salary)::int FROM users ORDER BY id
SELECT STDEV(salary), VAR(salary) FROM users
= SELECT stddev_samp(salary), var_samp(salary) FROM users
SELECT LOG(100), LOG10(100)
= SELECT ln(100), log(100)
SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM users
= SELECT string_agg(name, ',' order by id) FROM users
SELECT CHARINDEX('b', name) FROM users ORDER BY id
= SELECT position('b' in name) FROM users ORDER BY id
SELECT u.id, x.c FROM users u CROSS APPLY (SELECT COUNT(*) AS c FROM orders o WHERE o.user_id = u.id) x ORDER BY u.id
= SELECT u.id, count(o.id) FROM users u left join orders o on o.user_id=u.id group by u.id ORDER BY u.id
SELECT [name] FROM [users] WHERE [id] = 1
= SELECT name FROM users WHERE id=1
SELECT COUNT_BIG(*) FROM users
= SELECT count(*) from users
SELECT SUBSTRING(name, 0, 3) FROM users ORDER BY id
= SELECT substring(name from 0 for 3) FROM users ORDER BY id
SELECT ROUND(amount, 0) FROM orders ORDER BY id
= SELECT round(amount,0) FROM orders ORDER BY id
