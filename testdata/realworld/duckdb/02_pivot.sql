-- PIVOT and UNPIVOT, as statements and as clauses.
PIVOT sales ON quarter USING sum(amount) GROUP BY region;

PIVOT sales ON quarter IN ('Q1', 'Q2') USING sum(amount) AS total, count(*) AS n GROUP BY region ORDER BY region LIMIT 10;

PIVOT (FROM sales WHERE amount > 0) ON year(sold_at), region USING max(amount);

PIVOT cities ON year USING first(population);

UNPIVOT monthly_sales ON jan, feb, mar INTO NAME month VALUE amount;

UNPIVOT monthly_sales ON COLUMNS(* EXCLUDE (employee_id, dept)) INTO NAME month VALUE amount;

UNPIVOT monthly_sales ON (jan, feb, mar) AS q1, (apr, may, jun) AS q2 INTO NAME quarter VALUE m1, m2, m3;

SELECT * FROM sales PIVOT (sum(amount) AS total FOR quarter IN ('Q1' AS q1, 'Q2' AS q2) GROUP BY region) AS p;

SELECT * FROM sales PIVOT (sum(amount) FOR year IN (2025, 2026) region IN ('EU', 'US'));

SELECT * FROM sales PIVOT (sum(amount) FOR sold_on IN (DATE '2026-01-01' AS jan, DATE '2026-02-01' AS feb));

SELECT * FROM monthly_sales UNPIVOT (amount FOR month IN (jan, feb, mar AS march)) AS u;

SELECT * FROM monthly_sales UNPIVOT INCLUDE NULLS (amount FOR month IN (COLUMNS(* EXCLUDE (dept))));

WITH clean AS (FROM sales WHERE amount IS NOT NULL) PIVOT clean ON quarter USING sum(amount);

CREATE TABLE sales_wide AS PIVOT sales ON quarter USING sum(amount) GROUP BY region;
