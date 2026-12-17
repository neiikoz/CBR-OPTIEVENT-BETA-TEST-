-- Lecture seule : repère d'éventuels abus (abonnements donnés à la main, admins inconnus).
select id, name, plan, plan_status, plan_until, featured, created_at from companies order by created_at desc;
select c.name, m.user_id, u.email, m.role from members m join companies c on c.id=m.company_id left join auth.users u on u.id=m.user_id where m.role='admin' order by c.name;
select * from platform_admins;
select count(*) as comptes_total, count(*) filter (where created_at>now()-interval '1 day') as comptes_24h from auth.users;
select status, count(*) from access_requests group by status;
