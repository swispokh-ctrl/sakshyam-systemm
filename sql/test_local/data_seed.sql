-- pre-existing richer production-like state: extra members, roles, role_permissions and legacy business rows
insert into auth.users values ('00000000-0000-0000-0000-0000000000a2','safal@x'),('00000000-0000-0000-0000-0000000000a3','mgr@x'),('00000000-0000-0000-0000-0000000000a4','staff@x');
insert into public.company_members(company_id,user_id,role,is_active) values
 ('00000000-0000-0000-0000-00000000c001','00000000-0000-0000-0000-0000000000a2','admin',true),
 ('00000000-0000-0000-0000-00000000c001','00000000-0000-0000-0000-0000000000a3','manager',true),
 ('00000000-0000-0000-0000-00000000c001','00000000-0000-0000-0000-0000000000a4','staff',false);
insert into public.user_roles(user_id,is_admin) values ('00000000-0000-0000-0000-0000000000a2',true),('00000000-0000-0000-0000-0000000000a3',false),('00000000-0000-0000-0000-0000000000a4',false);
insert into public.role_permissions(company_id,role,module,can_view,can_create,can_update,can_delete) values
 ('00000000-0000-0000-0000-00000000c001','manager','orders',true,true,false,false),
 ('00000000-0000-0000-0000-00000000c001','staff','notes',true,false,false,false);
insert into public.orders(order_no,customer_name,total_amount) values ('O-1','Alice',100),('O-2','Bob',200);
insert into public.items(sku,name,price) values ('S1','Chair',50);
insert into public.staff(name,salary) values ('Ram',40000),('Sita',45000);
insert into public.staff_pay(staff_id,amount) select id,500 from public.staff;
insert into public.followups(customer_name,done) values ('Alice',false);
insert into public.production(item_name,qty_pcs) values ('Chair',10);
insert into public.advances(staff_id,amount) values (1,1000);
insert into public.outlets(name) values ('Main');
insert into public.dispatches(recipient) values ('Alice');
insert into public.purchases(material_name,total_amount) values ('Wood',999);
insert into public.notes(title,body) values ('n1','b1'),('n2','b2');
insert into public.materials(company_id,name) values ('00000000-0000-0000-0000-00000000c001','Oak');
insert into public.payments(company_id,amount) values ('00000000-0000-0000-0000-00000000c001',77);
