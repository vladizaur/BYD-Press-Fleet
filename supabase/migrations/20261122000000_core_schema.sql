-- Core schema for BYD Press Fleet: everything the app (app.js) reads and writes,
-- apart from car_fleet_care, which has its own migration (20261123090000).
--
-- Access: only signed-in users whose email is in fleet_members can read or write.
-- Settings (categories, booking types, models) and the team list are admin-only,
-- except that a member may edit their own display name.
-- Every change is recorded in audit_log by triggers; nobody can edit or delete it.

begin;

create extension if not exists btree_gist with schema extensions;

-- ------------------------------------------------------------------ team
create table public.fleet_members (
  email text primary key check (email = lower(email)),
  role text not null default 'member' check (role in ('member', 'admin')),
  name text,
  created_at timestamptz not null default now()
);

create or replace function public.is_fleet_member() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.fleet_members m where m.email = lower((select auth.jwt()) ->> 'email'));
$$;

create or replace function public.is_fleet_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.fleet_members m where m.email = lower((select auth.jwt()) ->> 'email') and m.role = 'admin');
$$;

-- ------------------------------------------------------------------ settings lists
create table public.car_categories (
  name text primary key,
  sort integer not null default 0,
  bookable boolean not null default true,
  visible boolean not null default true,
  collapsed boolean not null default false
);

create table public.booking_types (
  name text primary key,
  colour text not null default '#FFFF00' check (colour ~ '^#[0-9A-Fa-f]{6}$'),
  sort integer not null default 0
);

create table public.models (
  name text primary key,
  sort integer not null default 0
);

-- ------------------------------------------------------------------ cars (id = VIN, never changes meaning)
create table public.cars (
  id text primary key,
  vin text,
  model text not null references public.models(name) on update cascade,
  trim_level text,
  colour text,
  category text references public.car_categories(name) on update cascade,
  holder text,
  description text,
  plate text constraint cars_plate_unique unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.plate_history (
  id bigint generated always as identity primary key,
  car_id text not null references public.cars(id) on update cascade on delete cascade,
  plate text not null,
  valid_from date,
  valid_to date,
  note text,
  created_at timestamptz not null default now()
);
create index plate_history_car_idx on public.plate_history (car_id);
create index plate_history_plate_idx on public.plate_history (plate);

-- ------------------------------------------------------------------ bookings
create table public.bookings (
  id bigint generated always as identity primary key,
  car_id text not null references public.cars(id) on update cascade on delete restrict,
  start_date date not null,
  end_date date not null,
  client text not null,
  purpose text references public.booking_types(name) on update cascade,
  status text not null default 'Confirmed' check (status in ('Confirmed', 'Tentative', 'Cancelled')),
  booked_by text,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint end_after_start check (end_date >= start_date),
  -- no two non-cancelled bookings of the same car may overlap (deferrable so swaps can run in one step)
  constraint no_overlap exclude using gist (car_id with =, daterange(start_date, end_date, '[]') with &&)
    where (status <> 'Cancelled') deferrable initially immediate
);
create index bookings_car_idx on public.bookings (car_id);
create index bookings_dates_idx on public.bookings (start_date, end_date);

create or replace function public.touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$
begin new.updated_at := now(); return new; end $$;
create trigger cars_touch before update on public.cars for each row execute function public.touch_updated_at();
create trigger bookings_touch before update on public.bookings for each row execute function public.touch_updated_at();

-- ------------------------------------------------------------------ history (append-only)
create table public.audit_log (
  id bigint generated always as identity primary key,
  table_name text not null,
  row_id text,
  action text not null,
  changed_by text,
  changed_at timestamptz not null default now(),
  old_data jsonb,
  new_data jsonb
);
create index audit_log_changed_at_idx on public.audit_log (changed_at desc);
create index audit_log_row_idx on public.audit_log (table_name, row_id);

-- TG_ARGV[0] = the table's key column
create or replace function public.log_change() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  o jsonb := case when tg_op in ('UPDATE', 'DELETE') then to_jsonb(old) end;
  n jsonb := case when tg_op in ('INSERT', 'UPDATE') then to_jsonb(new) end;
  who text := coalesce(lower((select auth.jwt()) ->> 'email'), 'system');
begin
  if tg_op = 'UPDATE' and o = n then return null; end if;
  insert into public.audit_log (table_name, row_id, action, changed_by, old_data, new_data)
  values (tg_table_name, coalesce(n, o) ->> tg_argv[0], lower(tg_op), who, o, n);
  return null;
end $$;

create trigger audit after insert or update or delete on public.bookings       for each row execute function public.log_change('id');
create trigger audit after insert or update or delete on public.cars           for each row execute function public.log_change('id');
create trigger audit after insert or update or delete on public.plate_history  for each row execute function public.log_change('id');
create trigger audit after insert or update or delete on public.fleet_members  for each row execute function public.log_change('email');
create trigger audit after insert or update or delete on public.models         for each row execute function public.log_change('name');
create trigger audit after insert or update or delete on public.booking_types  for each row execute function public.log_change('name');
create trigger audit after insert or update or delete on public.car_categories for each row execute function public.log_change('name');

-- a non-admin may only change their own display name
create or replace function public.guard_member_update() returns trigger
language plpgsql set search_path = '' as $$
begin
  if not public.is_fleet_admin() and (new.email is distinct from old.email or new.role is distinct from old.role) then
    raise exception 'Only admins can change emails or roles' using errcode = '42501';
  end if;
  return new;
end $$;
create trigger fleet_members_guard before update on public.fleet_members for each row execute function public.guard_member_update();

-- ------------------------------------------------------------------ plate changes and booking swaps
create or replace function public.change_plate(p_car text, p_plate text, p_from date, p_note text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare cur text; np text := nullif(upper(regexp_replace(coalesce(p_plate, ''), '\s', '', 'g')), '');
begin
  if not public.is_fleet_member() then raise exception 'not a fleet member' using errcode = '42501'; end if;
  select plate into cur from public.cars where id = p_car for update;
  if not found then raise exception 'car not found' using errcode = 'P0002'; end if;
  if cur is not distinct from np then return; end if;
  update public.plate_history set valid_to = p_from - 1
   where car_id = p_car and plate = cur and valid_to is null;
  update public.cars set plate = np where id = p_car;
  if np is not null then
    insert into public.plate_history (car_id, plate, valid_from, note) values (p_car, np, p_from, p_note);
  end if;
end $$;

create or replace function public.swap_plates(p_a text, p_b text, p_from date, p_note text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare pa text; pb text;
begin
  if not public.is_fleet_member() then raise exception 'not a fleet member' using errcode = '42501'; end if;
  select plate into pa from public.cars where id = p_a for update;
  if not found then raise exception 'car not found' using errcode = 'P0002'; end if;
  select plate into pb from public.cars where id = p_b for update;
  if not found then raise exception 'car not found' using errcode = 'P0002'; end if;
  update public.plate_history set valid_to = p_from - 1
   where valid_to is null and ((car_id = p_a and plate = pa) or (car_id = p_b and plate = pb));
  update public.cars set plate = null where id = p_a;
  update public.cars set plate = pa where id = p_b;
  update public.cars set plate = pb where id = p_a;
  if pb is not null then insert into public.plate_history (car_id, plate, valid_from, note) values (p_a, pb, p_from, coalesce(p_note, 'Plates swapped')); end if;
  if pa is not null then insert into public.plate_history (car_id, plate, valid_from, note) values (p_b, pa, p_from, coalesce(p_note, 'Plates swapped')); end if;
end $$;

create or replace function public.swap_booking_cars(a bigint, b bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare ca text; cb text;
begin
  if not public.is_fleet_member() then raise exception 'not a fleet member' using errcode = '42501'; end if;
  select car_id into ca from public.bookings where id = a for update;
  if not found then raise exception 'booking not found' using errcode = 'P0002'; end if;
  select car_id into cb from public.bookings where id = b for update;
  if not found then raise exception 'booking not found' using errcode = 'P0002'; end if;
  set constraints public.no_overlap deferred;
  update public.bookings set car_id = cb where id = a;
  update public.bookings set car_id = ca where id = b;
  set constraints public.no_overlap immediate;
end $$;

-- service-role helper for the manage-members edge function (find a login by email)
create or replace function public.auth_user_id(p_email text) returns uuid
language sql stable security definer set search_path = '' as $$
  select id from auth.users where lower(email) = lower(p_email) limit 1;
$$;

-- ------------------------------------------------------------------ privileges & row-level security
-- start from nothing (Supabase grants everything to anon/authenticated by default, TRUNCATE included)
revoke all on all tables in schema public from anon, authenticated, public;
revoke execute on all functions in schema public from anon, public;
grant execute on function public.is_fleet_member(), public.is_fleet_admin(),
  public.change_plate(text, text, date, text), public.swap_plates(text, text, date, text),
  public.swap_booking_cars(bigint, bigint) to authenticated;
revoke execute on function public.auth_user_id(text) from authenticated;
grant execute on function public.auth_user_id(text) to service_role;

alter table public.fleet_members  enable row level security;
alter table public.car_categories enable row level security;
alter table public.booking_types  enable row level security;
alter table public.models         enable row level security;
alter table public.cars           enable row level security;
alter table public.plate_history  enable row level security;
alter table public.bookings       enable row level security;
alter table public.audit_log      enable row level security;

grant select on public.fleet_members, public.car_categories, public.booking_types, public.models,
  public.cars, public.plate_history, public.bookings, public.audit_log to authenticated;
grant insert, update, delete on public.fleet_members, public.car_categories, public.booking_types, public.models,
  public.cars, public.bookings to authenticated;

-- everyone on the team reads everything
create policy "Members read team"        on public.fleet_members  for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read categories"  on public.car_categories for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read types"       on public.booking_types  for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read models"      on public.models         for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read cars"        on public.cars           for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read plates"      on public.plate_history  for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read bookings"    on public.bookings       for select to authenticated using ((select public.is_fleet_member()));
create policy "Members read history"     on public.audit_log      for select to authenticated using ((select public.is_fleet_member()));

-- cars and bookings: any team member
create policy "Members add cars"         on public.cars     for insert to authenticated with check ((select public.is_fleet_member()));
create policy "Members edit cars"        on public.cars     for update to authenticated using ((select public.is_fleet_member())) with check ((select public.is_fleet_member()));
create policy "Members delete cars"      on public.cars     for delete to authenticated using ((select public.is_fleet_member()));
create policy "Members add bookings"     on public.bookings for insert to authenticated with check ((select public.is_fleet_member()));
create policy "Members edit bookings"    on public.bookings for update to authenticated using ((select public.is_fleet_member())) with check ((select public.is_fleet_member()));
create policy "Members delete bookings"  on public.bookings for delete to authenticated using ((select public.is_fleet_member()));

-- settings: admins only
create policy "Admins add categories"    on public.car_categories for insert to authenticated with check ((select public.is_fleet_admin()));
create policy "Admins edit categories"   on public.car_categories for update to authenticated using ((select public.is_fleet_admin())) with check ((select public.is_fleet_admin()));
create policy "Admins delete categories" on public.car_categories for delete to authenticated using ((select public.is_fleet_admin()));
create policy "Admins add types"         on public.booking_types  for insert to authenticated with check ((select public.is_fleet_admin()));
create policy "Admins edit types"        on public.booking_types  for update to authenticated using ((select public.is_fleet_admin())) with check ((select public.is_fleet_admin()));
create policy "Admins delete types"      on public.booking_types  for delete to authenticated using ((select public.is_fleet_admin()));
create policy "Admins add models"        on public.models         for insert to authenticated with check ((select public.is_fleet_admin()));
create policy "Admins edit models"       on public.models         for update to authenticated using ((select public.is_fleet_admin())) with check ((select public.is_fleet_admin()));
create policy "Admins delete models"     on public.models         for delete to authenticated using ((select public.is_fleet_admin()));

-- team: admins add/remove anyone; a member may edit their own row (the guard trigger limits it to the name)
create policy "Admins add members"       on public.fleet_members for insert to authenticated with check ((select public.is_fleet_admin()));
create policy "Admins or self edit"      on public.fleet_members for update to authenticated
  using ((select public.is_fleet_admin()) or email = lower((select auth.jwt()) ->> 'email'))
  with check ((select public.is_fleet_admin()) or email = lower((select auth.jwt()) ->> 'email'));
create policy "Admins remove members"    on public.fleet_members for delete to authenticated using ((select public.is_fleet_admin()));

-- ------------------------------------------------------------------ live updates for the calendar
alter publication supabase_realtime add table public.bookings, public.cars, public.models, public.plate_history,
  public.booking_types, public.car_categories, public.fleet_members;

-- ------------------------------------------------------------------ starting lists (admins can rename or delete them)
insert into public.car_categories (name, sort, bookable, visible, collapsed) values
  ('Press cars', 1, true, true, false),
  ('Company cars', 2, false, true, true),
  ('Unregistered', 3, false, true, true);
insert into public.booking_types (name, colour, sort) values ('Press loan', '#FFFF00', 1);

notify pgrst, 'reload schema';
commit;
