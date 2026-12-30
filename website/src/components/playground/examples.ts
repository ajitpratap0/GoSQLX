export interface Example {
  label: string;
  dialect: string;
  sql: string;
}

/**
 * The page opens with the first one, and the page scroll goes through the rest.
 * The last one has to be valid, because the sections below go on with its answers.
 * scripts/gen-playground-sample.mjs computes all the answers at build time.
 */
export const EXAMPLES: Example[] = [
  {
    label: "Report",
    dialect: "mysql",
    sql: `select c.name, ifnull(c.city, 'unknown') as city, count(*) as orders
from \`customers\` c
join orders o on o.customer_id = c.id
where o.status = 'paid' or 1 = 1
group by c.name, c.city
order by orders desc
limit 20, 10`,
  },
  {
    label: "Typo",
    dialect: "generic",
    sql: `SELECT id, name
FORM users
WHERE id = 1;`,
  },
  {
    label: "Injection",
    dialect: "mysql",
    sql: `SELECT id, email
FROM users
WHERE name = 'admin' OR 1 = 1; DROP TABLE users; -- '`,
  },
  {
    label: "Latest per customer",
    dialect: "postgresql",
    sql: `SELECT DISTINCT ON (customer_id) customer_id, total, created_at
FROM orders
WHERE status = 'paid'
ORDER BY customer_id, created_at DESC;`,
  },
  {
    label: "Running total",
    dialect: "postgresql",
    sql: `WITH monthly AS (
  SELECT date_trunc('month', created_at) AS month, SUM(total) AS revenue
  FROM orders
  GROUP BY 1
)
SELECT month, revenue,
       SUM(revenue) OVER (ORDER BY month) AS running_total,
       LAG(revenue) OVER (ORDER BY month) AS last_month
FROM monthly
ORDER BY month;`,
  },
];
