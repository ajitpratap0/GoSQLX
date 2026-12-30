SELECT SUM(o.total) FROM orders o JOIN items i ON i.order_id = o.id;
