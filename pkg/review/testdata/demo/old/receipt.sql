SELECT o.id, r.code FROM orders o INNER JOIN receipts r ON r.order_id = o.id;
