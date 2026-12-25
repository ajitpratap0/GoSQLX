select id,name,email from users where active=true and role in('admin','user')order by created_at desc;
