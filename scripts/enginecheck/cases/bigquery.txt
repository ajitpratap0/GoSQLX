-- One statement on each line; see loadCases in cases.go for the format.
SELECT IF(salary > 90000, 'hi', 'lo') FROM users ORDER BY id
= SELECT case when salary>90000 then 'hi' else 'lo' end FROM users ORDER BY id
SELECT IFNULL(dept, 'none') FROM users ORDER BY id
= SELECT coalesce(dept,'none') FROM users ORDER BY id
SELECT CONCAT(name, dept) FROM users ORDER BY id
= SELECT name||dept FROM users ORDER BY id
SELECT a / b FROM nums ORDER BY k
= SELECT a::numeric/b FROM nums ORDER BY k
SELECT DIV(a, b), MOD(a, b) FROM nums ORDER BY k
= SELECT div(a,b), mod(a,b) FROM nums ORDER BY k
SELECT SAFE_CAST('5' AS INT64)
= SELECT 5
SELECT CAST(id AS STRING), CAST('2.5' AS FLOAT64) FROM users ORDER BY id
= SELECT id::text, 2.5 FROM users ORDER BY id
SELECT DATE_ADD(ordered_on, INTERVAL 7 DAY) FROM orders ORDER BY id
= SELECT ordered_on+7 FROM orders ORDER BY id
SELECT DATE_DIFF(ordered_on, DATE '2026-01-01', DAY) FROM orders ORDER BY id
= SELECT ordered_on-date '2026-01-01' FROM orders ORDER BY id
SELECT DATE_TRUNC(ordered_on, MONTH) FROM orders ORDER BY id
= SELECT date_trunc('month', ordered_on)::date FROM orders ORDER BY id
SELECT EXTRACT(YEAR FROM created_at), EXTRACT(DAYOFWEEK FROM created_at) FROM users ORDER BY id
= SELECT extract(year from created_at)::int, extract(dow from created_at)::int+1 FROM users ORDER BY id
SELECT STRING_AGG(name, ',' ORDER BY id) FROM users
= SELECT string_agg(name, ',' order by id) FROM users
SELECT COUNTIF(active) FROM users
= SELECT count(*) filter (where active) from users
SELECT id FROM users ORDER BY dept, id
= SELECT id FROM users ORDER BY dept NULLS FIRST, id
SELECT id FROM users ORDER BY salary DESC, id
= SELECT id FROM users ORDER BY salary DESC NULLS LAST, id
SELECT SUBSTR(name, -2) FROM users ORDER BY id
= SELECT right(name,2) FROM users ORDER BY id
SELECT id FROM users QUALIFY ROW_NUMBER() OVER (PARTITION BY dept ORDER BY id) = 1 ORDER BY id
= SELECT id FROM users WHERE id in (1,3,5) ORDER BY id
SELECT * EXCEPT (email, created_at, active) FROM users ORDER BY id
= SELECT id,name,dept,salary,manager_id FROM users ORDER BY id
SELECT x FROM UNNEST([1, 2, 3]) AS x ORDER BY x
= SELECT generate_series(1,3)
SELECT GREATEST(a, b) FROM nums ORDER BY k
= SELECT case when a is null then null else greatest(a,b) end FROM nums ORDER BY k
SELECT LOG(100), LOG(100, 10), LN(1)
= SELECT ln(100), 2, 0
SELECT STDDEV(salary), VARIANCE(salary) FROM users
= SELECT stddev_samp(salary), var_samp(salary) FROM users
SELECT REGEXP_CONTAINS(name, '^[A-Z]') FROM users ORDER BY id
= SELECT name ~ '^[A-Z]' FROM users ORDER BY id
SELECT id FROM users WHERE name = "Ada"
= SELECT 1
SELECT `name` FROM `users` WHERE id = 1
= SELECT name FROM users WHERE id=1
