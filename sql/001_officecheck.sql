-- =====================================================================
-- OfficeCheck v1 — database schema and secure functions (Supabase / Postgres)
-- Run once in the Supabase SQL editor. Safe to re-run: it replaces functions.
-- All tables are locked (RLS on, no policies). The app only uses the
-- functions at the bottom, which check the staff PIN or the admin login.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- tables ----------
create table if not exists organizations (
  id                   uuid primary key default gen_random_uuid(),
  code                 text unique not null check (code ~ '^[a-z0-9][a-z0-9-]{2,39}$'),
  name                 text not null check (length(name) between 2 and 100),
  timezone             text not null default 'Asia/Dhaka',
  office_lat           double precision,
  office_lng           double precision,
  office_radius_m      int  not null default 150 check (office_radius_m between 30 and 5000),
  require_location     boolean not null default true,
  allow_no_location    boolean not null default true,   -- staff may save "without location" (marked for review)
  outside_policy       text not null default 'block' check (outside_policy in ('block','review')), -- outside the office: block, or save and mark for review
  field_visits_enabled boolean not null default false,
  visit_tasks          text[] not null default '{}',   -- chips shown at "Leave site", e.g. {Delivery,Meeting}
  visit_task_options   jsonb not null default '{}',    -- required sub-options per chip, e.g. {"Home Visit":["TENS","UST"]}
  max_ta               int  not null default 2000 check (max_ta between 0 and 100000),
  location_keep_months int  not null default 12 check (location_keep_months between 1 and 120),
  max_shift_hours      int  not null default 16,
  max_trip_hours       int  not null default 12,
  active               boolean not null default true,
  created_at           timestamptz not null default now()
);

create table if not exists org_admins (
  org_id  uuid not null references organizations(id) on delete cascade,
  user_id uuid not null,                     -- auth.users.id of the client's admin
  primary key (org_id, user_id)
);

create table if not exists employees (
  id              uuid primary key default gen_random_uuid(),
  org_id          uuid not null references organizations(id) on delete cascade,
  name            text not null check (length(name) between 2 and 80),
  designation     text,
  pin_hash        text,
  duty_start      time,
  duty_end        time,
  off_days        int[] not null default '{}',   -- 0 = Sunday ... 6 = Saturday
  grace_minutes   int  not null default 15 check (grace_minutes between 0 and 240),
  active          boolean not null default true,
  fail_short      int not null default 0,
  fail_long       int not null default 0,
  fail_long_since timestamptz,
  locked_until    timestamptz,
  created_at      timestamptz not null default now(),
  unique (org_id, name)
);

create table if not exists attendance (
  id             bigint generated always as identity primary key,
  org_id         uuid not null references organizations(id) on delete cascade,
  employee_id    uuid not null references employees(id) on delete cascade,
  check_in       timestamptz not null default now(),
  in_lat double precision, in_lng double precision, in_noloc boolean not null default false,
  check_out      timestamptz,
  out_lat double precision, out_lng double precision, out_noloc boolean not null default false,
  in_dist_m int, out_dist_m int,             -- set only when saved outside the office (review policy)
  status         text not null default 'in' check (status in ('in','out','no_checkout')),
  location_removed boolean not null default false
);
create index if not exists attendance_emp_idx on attendance (employee_id, check_in desc);
create index if not exists attendance_org_idx on attendance (org_id, check_in desc);

create table if not exists visits (
  id             bigint generated always as identity primary key,
  org_id         uuid not null references organizations(id) on delete cascade,
  employee_id    uuid not null references employees(id) on delete cascade,
  client_ref     text not null,
  client_name    text,
  client_contact text,
  client_area    text not null,
  status         text not null default 'left_office'
                 check (status in ('left_office','arrived','left_site','back','incomplete')),
  left_office_at timestamptz not null default now(), lo_lat double precision, lo_lng double precision, lo_noloc boolean not null default false,
  arrived_at     timestamptz, ar_lat double precision, ar_lng double precision, ar_noloc boolean not null default false,
  left_site_at   timestamptz, ls_lat double precision, ls_lng double precision, ls_noloc boolean not null default false,
  back_at        timestamptz, bk_lat double precision, bk_lng double precision, bk_noloc boolean not null default false,
  lo_dist_m int, bk_dist_m int,
  work_done      text,
  work_detail    text,                       -- the sub-option picked for work_done, if it has any
  notes          text,
  ta             int,
  location_removed boolean not null default false
);
create index if not exists visits_emp_idx on visits (employee_id, left_office_at desc);
create index if not exists visits_org_idx on visits (org_id, left_office_at desc);

create table if not exists app_meta (key text primary key, value text);

-- upgrades for databases created before these columns existed
alter table organizations add column if not exists outside_policy text not null default 'block' check (outside_policy in ('block','review'));
alter table attendance add column if not exists in_dist_m int;
alter table attendance add column if not exists out_dist_m int;
alter table visits add column if not exists lo_dist_m int;
alter table visits add column if not exists bk_dist_m int;
alter table organizations add column if not exists visit_task_options jsonb not null default '{}';
alter table visits add column if not exists work_detail text;

alter table organizations enable row level security;
alter table org_admins    enable row level security;
alter table employees     enable row level security;
alter table attendance    enable row level security;
alter table visits        enable row level security;
alter table app_meta      enable row level security;

-- ---------- helpers (not callable by the app) ----------
create or replace function oc_dist_m(a_lat double precision, a_lng double precision, b_lat double precision, b_lng double precision)
returns double precision language sql immutable as $$
  select 2 * 6371000 * asin(least(1, sqrt(
    power(sin(radians(b_lat - a_lat) / 2), 2) +
    cos(radians(a_lat)) * cos(radians(b_lat)) * power(sin(radians(b_lng - a_lng) / 2), 2))));
$$;

create or replace function oc_clean(t text, maxlen int)
returns text language sql immutable as $$
  select nullif(left(btrim(coalesce(t, '')), maxlen), '');
$$;

create or replace function oc_away(m int)
returns text language sql immutable as $$
  select case when m is null then '' when m < 1000 then m || ' m away' else round(m / 1000.0, 1) || ' km away' end;
$$;

create or replace function oc_tlabel(t timestamptz, tz text)
returns text language sql stable as $$
  select case when t is null then '' else to_char(t at time zone tz, 'HH12:MI AM') end;
$$;

-- On time / late / left early / off-day duty for one office record
create or replace function oc_day_info(tz text, d_start time, d_end time, off int[], grace int,
                                       t_in timestamptz, t_out timestamptz,
                                       out kind text, out late int, out early int)
language plpgsql stable as $$
declare li timestamp; lo timestamp; m int; s int; end_ts timestamp;
begin
  kind := ''; late := 0; early := 0;
  if t_in is null then return; end if;
  li := t_in at time zone tz;
  if extract(dow from li)::int = any(coalesce(off, '{}')) then kind := 'off'; return; end if;
  if d_start is null then return; end if;
  m := extract(hour from li)::int * 60 + extract(minute from li)::int;
  s := extract(hour from d_start)::int * 60 + extract(minute from d_start)::int;
  late := case when m > s + coalesce(grace, 0) then m - s else 0 end;
  kind := case when late > 0 then 'late' else 'ontime' end;
  if d_end is not null and t_out is not null then
    end_ts := li::date + d_end;
    if d_end <= d_start then end_ts := end_ts + interval '1 day'; end if;
    lo := t_out at time zone tz;
    if lo < end_ts then early := round(extract(epoch from end_ts - lo) / 60)::int; end if;
  end if;
end $$;

-- Staff sign-in by organization code + employee + 6-digit PIN, with lockout.
-- Returns err instead of raising, so the failed-attempt counters are saved.
create or replace function oc_staff_auth(p_code text, p_emp uuid, p_pin text,
                                         out o organizations, out e employees, out err text)
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare v_long int; v_short int;
begin
  select * into o from organizations where code = lower(btrim(p_code)) and active;
  if not found then err := 'This office link is not valid. Ask your admin for the right link.'; return; end if;
  select * into e from employees where id = p_emp and org_id = o.id and active;
  if not found then err := 'Select your name from the list.'; return; end if;
  if e.pin_hash is null then err := 'No PIN is set for ' || e.name || '. Ask your admin for your PIN.'; e := null; return; end if;
  if e.locked_until is not null and e.locked_until > now() then
    err := case when e.fail_long >= 10
      then 'Too many wrong PINs for ' || e.name || '. This name is locked for a few hours. Ask your admin to reset your PIN.'
      else 'Too many wrong PINs for ' || e.name || '. Try again in 15 minutes.' end;
    e := null; return;
  end if;
  if coalesce(p_pin, '') !~ '^[0-9]{6}$' or crypt(p_pin, e.pin_hash) <> e.pin_hash then
    v_long  := case when e.fail_long_since is null or e.fail_long_since < now() - interval '6 hours' then 1 else e.fail_long + 1 end;
    v_short := e.fail_short + 1;
    update employees set
      fail_long = v_long,
      fail_long_since = case when v_long = 1 then now() else e.fail_long_since end,
      fail_short = case when v_short >= 5 then 0 else v_short end,
      locked_until = case when v_long >= 10 then now() + interval '6 hours'
                          when v_short >= 5 then now() + interval '15 minutes' else null end
    where id = e.id;
    err := case when coalesce(p_pin, '') ~ '^[0-9]{6}$' then 'Wrong PIN for ' || e.name || '.' else 'PIN must be 6 digits.' end;
    e := null; return;
  end if;
  if e.fail_short > 0 or e.fail_long > 0 or e.locked_until is not null then
    update employees set fail_short = 0, fail_long = 0, fail_long_since = null, locked_until = null where id = e.id;
  end if;
end $$;

-- Location rules: required unless "without location" is allowed and chosen; office steps must be near the office.
-- Returns the distance in metres when the step is saved outside the office (review policy), otherwise null.
drop function if exists oc_check_location(organizations, double precision, double precision, boolean, boolean);
create or replace function oc_check_location(o organizations, p_lat double precision, p_lng double precision,
                                             p_noloc boolean, at_office boolean)
returns int language plpgsql stable as $$
declare d double precision;
begin
  if coalesce(p_noloc, false) then
    if not o.allow_no_location then raise exception 'Location is required. Turn on location access and try again.'; end if;
    return null;
  end if;
  if p_lat is null or p_lng is null or abs(p_lat) > 90 or abs(p_lng) > 180 then
    if o.require_location then raise exception 'Location is required. Turn on location access and try again.'; end if;
    return null;
  end if;
  if at_office and o.office_lat is not null and o.office_lng is not null then
    d := oc_dist_m(o.office_lat, o.office_lng, p_lat, p_lng);
    if d > o.office_radius_m then
      if o.outside_policy = 'review' then return round(d)::int; end if;
      raise exception 'You are %. This step must be done at the office.', oc_away(round(d)::int);
    end if;
  end if;
  return null;
end $$;

-- Erase GPS coordinates older than each organization's keep period (at most once a day)
create or replace function oc_purge_daily()
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if (select value from app_meta where key = 'last_purge') = current_date::text then return; end if;
  insert into app_meta (key, value) values ('last_purge', current_date::text)
    on conflict (key) do update set value = excluded.value;
  update attendance a set in_lat = null, in_lng = null, out_lat = null, out_lng = null, location_removed = true
    from organizations o
   where a.org_id = o.id and not a.location_removed
     and a.check_in < now() - make_interval(months => o.location_keep_months);
  update visits v set lo_lat = null, lo_lng = null, ar_lat = null, ar_lng = null,
                      ls_lat = null, ls_lng = null, bk_lat = null, bk_lng = null, location_removed = true
    from organizations o
   where v.org_id = o.id and not v.location_removed
     and v.left_office_at < now() - make_interval(months => o.location_keep_months);
end $$;

-- Everything the staff screen shows for one person
create or replace function oc_state(o organizations, e employees)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare
  tz text := o.timezone;
  m_this date := date_trunc('month', now() at time zone tz)::date;
  m_prev date := (date_trunc('month', now() at time zone tz) - interval '1 month')::date;
  res jsonb;
begin
  with rows as (
    select a.*, d.kind, d.late, d.early,
           (a.status = 'in' and a.check_in > now() - make_interval(hours => o.max_shift_hours)) as open_now,
           date_trunc('month', a.check_in at time zone tz)::date as mon
      from attendance a
      cross join lateral oc_day_info(tz, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, a.check_in, a.check_out) d
     where a.employee_id = e.id and a.check_in >= (m_prev::timestamp at time zone tz)
  ), summ as (
    select mon,
           count(*) filter (where kind <> 'off')                  as days,
           count(*) filter (where kind = 'ontime')                as on_time,
           count(*) filter (where kind = 'late')                  as late,
           coalesce(sum(late) filter (where kind = 'late'), 0)    as late_mins,
           count(*) filter (where early > 0)                      as early,
           coalesce(sum(early), 0)                                as early_mins,
           count(*) filter (where kind = 'off')                   as off_duty
      from rows group by mon
  )
  select jsonb_build_object(
    'employee', jsonb_build_object('id', e.id, 'name', e.name),
    'duty', jsonb_build_object(
        'set', e.duty_start is not null,
        'start', case when e.duty_start is null then '' else to_char(e.duty_start, 'FMHH12:MI AM') end,
        'end',   case when e.duty_end   is null then '' else to_char(e.duty_end,   'FMHH12:MI AM') end,
        'grace', e.grace_minutes,
        'off',   (select coalesce(string_agg((array['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'])[d + 1], ', ' order by d), '')
                    from unnest(e.off_days) d)),
    'office', coalesce((select jsonb_build_object('status',
                                                  case when r.status = 'in' and r.check_in > now() - make_interval(hours => o.max_shift_hours) then 'in' else 'out' end,
                                                  'since', oc_tlabel(r.check_in, tz))
                          from attendance r where r.employee_id = e.id order by r.check_in desc limit 1),
                       jsonb_build_object('status', 'out', 'since', '')),
    'month', jsonb_build_object(
        'cur',  (select to_jsonb(s) from (select to_char(m_this, 'FMMonth') as label, coalesce(days,0) days, coalesce(on_time,0) on_time,
                   coalesce(late,0) late, coalesce(late_mins,0) late_mins, coalesce(early,0) early, coalesce(early_mins,0) early_mins,
                   coalesce(off_duty,0) off_duty from (select 1) x left join summ on summ.mon = m_this) s),
        'prev', (select to_jsonb(s) from (select to_char(m_prev, 'FMMonth') as label, coalesce(days,0) days, coalesce(on_time,0) on_time,
                   coalesce(late,0) late, coalesce(late_mins,0) late_mins, coalesce(early,0) early, coalesce(early_mins,0) early_mins,
                   coalesce(off_duty,0) off_duty from (select 1) x left join summ on summ.mon = m_prev) s)),
    'recent', coalesce((select jsonb_agg(x order by x.t desc) from (
        select a.check_in t, to_char(a.check_in at time zone tz, 'DD Mon') as date,
               oc_tlabel(a.check_in, tz) as "in", oc_tlabel(a.check_out, tz) as "out",
               case when a.check_out is null then null else round(extract(epoch from a.check_out - a.check_in) / 3600.0, 2) end as hours,
               case when a.status = 'in' and a.check_in <= now() - make_interval(hours => o.max_shift_hours) then 'no_checkout' else a.status end as status,
               d.kind, d.late, d.early, (a.in_dist_m is not null or a.out_dist_m is not null) as outside
          from attendance a
          cross join lateral oc_day_info(tz, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, a.check_in, a.check_out) d
         where a.employee_id = e.id order by a.check_in desc limit 10) x), '[]'::jsonb),
    'trip', coalesce((select jsonb_build_object('status', v.status, 'client_ref', v.client_ref, 'client_name', v.client_name,
                                                'client_contact', v.client_contact, 'client_area', v.client_area,
                                                'left_office', oc_tlabel(v.left_office_at, tz), 'arrived', oc_tlabel(v.arrived_at, tz),
                                                'left_site', oc_tlabel(v.left_site_at, tz))
                         from visits v
                        where v.employee_id = e.id and v.status in ('left_office','arrived','left_site')
                          and v.left_office_at > now() - make_interval(hours => o.max_trip_hours)
                        order by v.left_office_at desc limit 1),
                     jsonb_build_object('status', 'none')),
    'visits', coalesce((select jsonb_agg(x order by x.t desc) from (
        select v.left_office_at t, to_char(v.left_office_at at time zone tz, 'DD Mon') as date, v.client_ref, v.client_name, v.client_area,
               v.status, oc_tlabel(v.left_office_at, tz) as left_office, oc_tlabel(v.arrived_at, tz) as arrived,
               oc_tlabel(v.left_site_at, tz) as left_site, oc_tlabel(v.back_at, tz) as back,
               case when v.arrived_at is not null and v.left_site_at is not null then round(extract(epoch from v.left_site_at - v.arrived_at) / 60)::int end as on_site_min,
               case when v.back_at is not null then round(extract(epoch from v.back_at - v.left_office_at) / 60)::int end as total_min,
               v.work_done, v.work_detail, v.ta, v.notes
          from visits v where v.employee_id = e.id order by v.left_office_at desc limit 5) x), '[]'::jsonb)
  ) into res;
  return res;
end $$;

-- =====================================================================
-- STAFF API (called by the staff page with the public key)
-- =====================================================================

-- Organization name, settings and staff names for the sign-in screen
create or replace function staff_org(p_code text)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare o organizations;
begin
  select * into o from organizations where code = lower(btrim(p_code)) and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'This office link is not valid. Ask your admin for the right link.'); end if;
  return jsonb_build_object('ok', true,
    'name', o.name, 'field_visits', o.field_visits_enabled, 'visit_tasks', to_jsonb(o.visit_tasks), 'visit_task_options', o.visit_task_options,
    'max_ta', o.max_ta, 'require_location', o.require_location, 'allow_no_location', o.allow_no_location,
    'outside_policy', o.outside_policy, 'office_set', o.office_lat is not null,
    'employees', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name) order by name)
                             from employees where org_id = o.id and active), '[]'::jsonb));
end $$;

create or replace function staff_state(p_code text, p_emp uuid, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare a record;
begin
  select * into a from oc_staff_auth(p_code, p_emp, p_pin);
  if a.err is not null then return jsonb_build_object('ok', false, 'pin_error', true, 'error', a.err); end if;
  return jsonb_build_object('ok', true, 'state', oc_state(a.o, a.e));
end $$;

-- p_action: 'in' | 'out'
create or replace function staff_office(p_code text, p_emp uuid, p_pin text, p_action text,
                                        p_lat double precision default null, p_lng double precision default null,
                                        p_noloc boolean default false)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare a record; o organizations; e employees; r attendance; msg text; info record; hrs numeric; v_dist int;
begin
  select * into a from oc_staff_auth(p_code, p_emp, p_pin);
  if a.err is not null then return jsonb_build_object('ok', false, 'pin_error', true, 'error', a.err); end if;
  o := a.o; e := a.e;
  if p_action not in ('in', 'out') then raise exception 'Unknown action.'; end if;
  v_dist := oc_check_location(o, p_lat, p_lng, p_noloc, true);
  perform oc_purge_daily();
  perform pg_advisory_xact_lock(hashtext(e.id::text));
  update attendance set status = 'no_checkout'
   where employee_id = e.id and status = 'in' and check_in <= now() - make_interval(hours => o.max_shift_hours);
  select * into r from attendance where employee_id = e.id and status = 'in' order by check_in desc limit 1;
  if p_action = 'in' then
    if found then raise exception 'Already checked in at %.', oc_tlabel(r.check_in, o.timezone); end if;
    insert into attendance (org_id, employee_id, in_lat, in_lng, in_noloc, in_dist_m)
      values (o.id, e.id, case when p_noloc then null else p_lat end, case when p_noloc then null else p_lng end, coalesce(p_noloc, false), v_dist)
      returning * into r;
    select * into info from oc_day_info(o.timezone, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, r.check_in, null);
    msg := 'Checked in at ' || oc_tlabel(r.check_in, o.timezone) || '.' ||
           case info.kind when 'off' then ' Off-day duty.' when 'late' then ' Late ' || info.late || ' min.' when 'ontime' then ' On time.' else '' end;
  else
    if not found then raise exception 'You are not checked in. Tap Check In first.'; end if;
    update attendance set check_out = now(),
           out_lat = case when p_noloc then null else p_lat end, out_lng = case when p_noloc then null else p_lng end,
           out_noloc = coalesce(p_noloc, false), out_dist_m = v_dist, status = 'out'
     where id = r.id returning * into r;
    hrs := round(extract(epoch from r.check_out - r.check_in) / 3600.0, 2);
    select * into info from oc_day_info(o.timezone, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, r.check_in, r.check_out);
    msg := 'Checked out at ' || oc_tlabel(r.check_out, o.timezone) || '. Worked ' || hrs || ' h.' ||
           case when info.early > 0 then ' Left early ' || info.early || ' min.' else '' end;
  end if;
  if v_dist is not null then msg := msg || ' Outside the office (' || oc_away(v_dist) || '), marked for review.'; end if;
  return jsonb_build_object('ok', true, 'message', msg, 'state', oc_state(o, e));
end $$;

-- Field visits: p_step 1 Leave office, 2 Arrive at site, 3 Leave site, 4 Back at office
create or replace function staff_visit(p_code text, p_emp uuid, p_pin text, p_step int, p_data jsonb default '{}'::jsonb,
                                       p_lat double precision default null, p_lng double precision default null,
                                       p_noloc boolean default false)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare a record; o organizations; e employees; v visits; msg text; need text; lat double precision; lng double precision;
        nl boolean := coalesce(p_noloc, false); ta_txt text; ta_val int; work text; v_dist int; detail text; opts jsonb; sel text[];
begin
  select * into a from oc_staff_auth(p_code, p_emp, p_pin);
  if a.err is not null then return jsonb_build_object('ok', false, 'pin_error', true, 'error', a.err); end if;
  o := a.o; e := a.e;
  if not o.field_visits_enabled then raise exception 'Field visits are not turned on for this office.'; end if;
  if p_step not between 1 and 4 then raise exception 'Unknown step.'; end if;
  v_dist := oc_check_location(o, p_lat, p_lng, nl, p_step in (1, 4));
  lat := case when nl then null else p_lat end; lng := case when nl then null else p_lng end;
  perform pg_advisory_xact_lock(hashtext(e.id::text));
  update visits set status = 'incomplete'
   where employee_id = e.id and status in ('left_office','arrived','left_site')
     and left_office_at <= now() - make_interval(hours => o.max_trip_hours);
  select * into v from visits where employee_id = e.id and status in ('left_office','arrived','left_site')
   order by left_office_at desc limit 1;

  if p_step = 1 then
    if found then raise exception 'A visit is already in progress. Finish it first.'; end if;
    if oc_clean(p_data->>'client_ref', 40) is null then raise exception 'Enter the Client ID.'; end if;
    if oc_clean(p_data->>'client_area', 120) is null then raise exception 'Enter the visit location.'; end if;
    if coalesce(p_data->>'client_contact', '') <> '' and (p_data->>'client_contact') !~ '^\+?[0-9 ()-]{6,20}$' then
      raise exception 'Contact number looks wrong. Use digits only, or leave it empty.';
    end if;
    insert into visits (org_id, employee_id, client_ref, client_name, client_contact, client_area, lo_lat, lo_lng, lo_noloc, lo_dist_m)
      values (o.id, e.id, oc_clean(p_data->>'client_ref', 40), oc_clean(p_data->>'client_name', 100),
              oc_clean(p_data->>'client_contact', 20), oc_clean(p_data->>'client_area', 120), lat, lng, nl, v_dist)
      returning * into v;
    msg := 'Left office at ' || oc_tlabel(v.left_office_at, o.timezone) || '.';
  else
    if not found then raise exception 'No visit in progress. Tap "Leave office" first.'; end if;
    need := (array['left_office','arrived','left_site'])[p_step - 1];
    if v.status <> need then
      raise exception 'Next step is: %.', case v.status when 'left_office' then 'Arrive at site' when 'arrived' then 'Leave site' else 'Back at office' end;
    end if;
    if p_step = 2 then
      update visits set arrived_at = now(), ar_lat = lat, ar_lng = lng, ar_noloc = nl, status = 'arrived' where id = v.id returning * into v;
      msg := 'Arrived at ' || oc_tlabel(v.arrived_at, o.timezone) || '.';
    elsif p_step = 3 then
      work := oc_clean(p_data->>'work_done', 200);
      if work is null then raise exception 'Select or type the work done before leaving.'; end if;
      -- options: one or more of the choice's options (array, or a single string), kept in the list's order
      opts := o.visit_task_options -> work;
      if jsonb_typeof(opts) = 'array' and jsonb_array_length(opts) > 0 then
        sel := array(select btrim(x) from jsonb_array_elements_text(case jsonb_typeof(p_data->'work_detail')
                       when 'array' then p_data->'work_detail'
                       when 'string' then jsonb_build_array(p_data->'work_detail')
                       else '[]'::jsonb end) x where btrim(x) <> '');
        if cardinality(sel) = 0 then raise exception 'Select at least one option for %.', work; end if;
        if exists (select 1 from unnest(sel) x where not (opts ? x)) then
          raise exception 'Choose the options for % from the list.', work; end if;
        select string_agg(t.opt, ', ' order by t.n) into detail
          from jsonb_array_elements_text(opts) with ordinality t(opt, n) where t.opt = any(sel);
      else
        detail := null;
      end if;
      update visits set left_site_at = now(), ls_lat = lat, ls_lng = lng, ls_noloc = nl, status = 'left_site',
                        work_done = work, work_detail = detail, notes = oc_clean(p_data->>'notes', 500)
       where id = v.id returning * into v;
      msg := 'Left site at ' || oc_tlabel(v.left_site_at, o.timezone) || coalesce(' (' || v.work_done || ': ' || v.work_detail || ')', '') || '. Time on site: ' ||
             round(extract(epoch from v.left_site_at - v.arrived_at) / 60)::int || ' min.';
    else
      ta_txt := btrim(coalesce(p_data->>'ta', ''));
      if ta_txt = '' then ta_val := 0;
      elsif ta_txt ~ '^[0-9]{1,6}$' and ta_txt::int <= o.max_ta then ta_val := ta_txt::int;
      else raise exception 'Travel allowance must be a whole number from 0 to %.', o.max_ta; end if;
      update visits set back_at = now(), bk_lat = lat, bk_lng = lng, bk_noloc = nl, bk_dist_m = v_dist, status = 'back', ta = ta_val
       where id = v.id returning * into v;
      msg := 'Back at office at ' || oc_tlabel(v.back_at, o.timezone) || '. Visit took ' ||
             round(extract(epoch from v.back_at - v.left_office_at) / 60)::int || ' min.';
    end if;
  end if;
  if v_dist is not null then msg := msg || ' Outside the office (' || oc_away(v_dist) || '), marked for review.'; end if;
  return jsonb_build_object('ok', true, 'message', msg, 'state', oc_state(o, e));
end $$;

-- =====================================================================
-- ADMIN API (called by the admin page after the admin signs in)
-- =====================================================================

create or replace function oc_require_admin(p_org uuid)
returns organizations language plpgsql stable security definer set search_path = public, pg_temp as $$
declare o organizations;
begin
  if auth.uid() is null then raise exception 'Please sign in.'; end if;
  select org.* into o from organizations org join org_admins oa on oa.org_id = org.id
   where org.id = p_org and oa.user_id = auth.uid();
  if not found then raise exception 'You are not an admin of this office.'; end if;
  return o;
end $$;

create or replace function admin_my_orgs()
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if auth.uid() is null then raise exception 'Please sign in.'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', o.id, 'code', o.code, 'name', o.name) order by o.name)
                     from organizations o join org_admins oa on oa.org_id = o.id where oa.user_id = auth.uid()), '[]'::jsonb);
end $$;

create or replace function admin_get_org(p_org uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare o organizations;
begin
  o := oc_require_admin(p_org);
  return jsonb_build_object(
    'org', to_jsonb(o) - 'created_at',
    'employees', coalesce((select jsonb_agg(jsonb_build_object(
        'id', id, 'name', name, 'designation', designation, 'active', active,
        'duty_start', case when duty_start is null then '' else to_char(duty_start, 'HH24:MI') end,
        'duty_end',   case when duty_end   is null then '' else to_char(duty_end, 'HH24:MI') end,
        'off_days', to_jsonb(off_days), 'grace_minutes', grace_minutes,
        'pin_set', pin_hash is not null, 'locked', locked_until is not null and locked_until > now())
      order by active desc, name) from employees where org_id = o.id), '[]'::jsonb));
end $$;

create or replace function admin_save_org(p_org uuid, s jsonb)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare o organizations;
begin
  o := oc_require_admin(p_org);
  if s ? 'office_lat' and s->>'office_lat' is not null and not (s->>'office_lat' ~ '^-?[0-9]+(\.[0-9]+)?$' and abs((s->>'office_lat')::float) <= 90) then
    raise exception 'Office latitude looks wrong.'; end if;
  if s ? 'office_lng' and s->>'office_lng' is not null and not (s->>'office_lng' ~ '^-?[0-9]+(\.[0-9]+)?$' and abs((s->>'office_lng')::float) <= 180) then
    raise exception 'Office longitude looks wrong.'; end if;
  update organizations set
    name                 = coalesce(oc_clean(s->>'name', 100), name),
    timezone             = coalesce(oc_clean(s->>'timezone', 60), timezone),
    office_lat           = case when s ? 'office_lat' then (s->>'office_lat')::float else office_lat end,
    office_lng           = case when s ? 'office_lng' then (s->>'office_lng')::float else office_lng end,
    office_radius_m      = coalesce((s->>'office_radius_m')::int, office_radius_m),
    require_location     = coalesce((s->>'require_location')::boolean, require_location),
    allow_no_location    = coalesce((s->>'allow_no_location')::boolean, allow_no_location),
    field_visits_enabled = coalesce((s->>'field_visits_enabled')::boolean, field_visits_enabled),
    outside_policy       = case when s->>'outside_policy' in ('block','review') then s->>'outside_policy' else outside_policy end,
    visit_tasks          = case when s ? 'visit_tasks' then
                             array(select left(btrim(x), 40) from jsonb_array_elements_text(s->'visit_tasks') x where btrim(x) <> '' limit 20)
                           else visit_tasks end,
    visit_task_options   = case when jsonb_typeof(s->'visit_task_options') = 'object' then
                             coalesce((select jsonb_object_agg(left(btrim(k), 40), (
                                 select coalesce(jsonb_agg(left(btrim(x), 40)), '[]'::jsonb)
                                   from (select x from jsonb_array_elements_text(case when jsonb_typeof(val) = 'array' then val else '[]'::jsonb end) x
                                          where btrim(x) <> '' limit 20) xs))
                                 from jsonb_each(s->'visit_task_options') t(k, val)
                                where btrim(k) <> '' and jsonb_typeof(val) = 'array' and jsonb_array_length(val) > 0), '{}'::jsonb)
                           else visit_task_options end,
    max_ta               = coalesce((s->>'max_ta')::int, max_ta),
    location_keep_months = coalesce((s->>'location_keep_months')::int, location_keep_months)
  where id = o.id;
  if not exists (select 1 from pg_timezone_names where name = (select timezone from organizations where id = o.id)) then
    raise exception 'Unknown time zone.'; end if;
  return admin_get_org(p_org);
end $$;

-- Add (p_emp null) or update one staff member. Times as 'HH:MM' (24h); off_days as [0..6]
create or replace function admin_save_employee(p_org uuid, p_emp uuid, d jsonb)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare o organizations; v_id uuid; nm text;
begin
  o := oc_require_admin(p_org);
  nm := oc_clean(d->>'name', 80);
  if p_emp is null and (nm is null or length(nm) < 2) then raise exception 'Enter the staff member''s name.'; end if;
  if nm is not null and exists (select 1 from employees where org_id = o.id and lower(name) = lower(nm) and id is distinct from p_emp) then
    raise exception 'Someone with this name already exists.'; end if;
  if p_emp is null then
    insert into employees (org_id, name) values (o.id, nm) returning id into v_id;
  else
    select id into v_id from employees where id = p_emp and org_id = o.id;
    if not found then raise exception 'Staff member not found.'; end if;
  end if;
  update employees set
    name          = coalesce(nm, name),
    designation   = case when d ? 'designation' then oc_clean(d->>'designation', 80) else designation end,
    duty_start    = case when d ? 'duty_start' then nullif(d->>'duty_start', '')::time else duty_start end,
    duty_end      = case when d ? 'duty_end'   then nullif(d->>'duty_end', '')::time   else duty_end end,
    off_days      = case when d ? 'off_days' then
                      array(select distinct x::int from jsonb_array_elements_text(d->'off_days') x where x ~ '^[0-6]$')
                    else off_days end,
    grace_minutes = coalesce((d->>'grace_minutes')::int, grace_minutes),
    active        = coalesce((d->>'active')::boolean, active)
  where id = v_id;
  return admin_get_org(p_org);
end $$;

create or replace function admin_set_pin(p_org uuid, p_emp uuid, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare o organizations;
begin
  o := oc_require_admin(p_org);
  if coalesce(p_pin, '') !~ '^[0-9]{6}$' then raise exception 'PIN must be exactly 6 digits.'; end if;
  if p_pin ~ '^(\d)\1{5}$' or p_pin in ('123456','654321','012345','123123') then
    raise exception 'This PIN is too easy to guess. Choose another.'; end if;
  update employees set pin_hash = crypt(p_pin, gen_salt('bf', 8)),
         fail_short = 0, fail_long = 0, fail_long_since = null, locked_until = null
   where id = p_emp and org_id = o.id;
  if not found then raise exception 'Staff member not found.'; end if;
  return jsonb_build_object('ok', true);
end $$;

-- Month report: one row per staff member + every office record + every visit (month 'YYYY-MM')
create or replace function admin_month(p_org uuid, p_month text)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare o organizations; m0 timestamptz; m1 timestamptz;
begin
  o := oc_require_admin(p_org);
  if coalesce(p_month, '') !~ '^[0-9]{4}-(0[1-9]|1[0-2])$' then raise exception 'Choose a month.'; end if;
  m0 := (p_month || '-01')::timestamp at time zone o.timezone;
  m1 := ((p_month || '-01')::date + interval '1 month')::timestamp at time zone o.timezone;
  return jsonb_build_object(
    'org', o.name, 'month', p_month, 'timezone', o.timezone,
    'summary', coalesce((select jsonb_agg(s order by s.late desc, s.early desc, s.name) from (
        select e.name, e.designation, e.duty_start is not null as duty_set,
               count(a.id) filter (where d.kind <> 'off') as days,
               count(a.id) filter (where d.kind = 'ontime') as on_time,
               count(a.id) filter (where d.kind = 'late') as late,
               coalesce(sum(d.late) filter (where d.kind = 'late'), 0) as late_mins,
               count(a.id) filter (where d.early > 0) as early,
               coalesce(sum(d.early), 0) as early_mins,
               count(a.id) filter (where d.kind = 'off') as off_duty,
               count(a.id) filter (where a.in_noloc or a.out_noloc) as no_location,
               count(a.id) filter (where a.in_dist_m is not null or a.out_dist_m is not null) as outside,
               coalesce(round(sum(extract(epoch from a.check_out - a.check_in)) / 3600.0, 1), 0) as hours,
               (select count(*) from visits v where v.employee_id = e.id and v.left_office_at >= m0 and v.left_office_at < m1) as visits,
               (select coalesce(sum(v.ta), 0) from visits v where v.employee_id = e.id and v.left_office_at >= m0 and v.left_office_at < m1) as ta
          from employees e
          left join attendance a on a.employee_id = e.id and a.check_in >= m0 and a.check_in < m1
          left join lateral oc_day_info(o.timezone, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, a.check_in, a.check_out) d on a.id is not null
         where e.org_id = o.id and (e.active or a.id is not null)
         group by e.id) s), '[]'::jsonb),
    'attendance', coalesce((select jsonb_agg(x order by x.t, x.name) from (
        select a.check_in t, e.name, to_char(a.check_in at time zone o.timezone, 'YYYY-MM-DD') as date,
               to_char(a.check_in at time zone o.timezone, 'Dy') as day,
               oc_tlabel(a.check_in, o.timezone) as "in", oc_tlabel(a.check_out, o.timezone) as "out",
               case when a.check_out is null then null else round(extract(epoch from a.check_out - a.check_in) / 3600.0, 2) end as hours,
               case when a.status = 'in' and a.check_in <= now() - make_interval(hours => o.max_shift_hours) then 'no_checkout' else a.status end as status,
               d.kind, d.late, d.early,
               case when a.in_noloc then 'NO LOCATION' when a.location_removed then 'removed' when a.in_lat is null then ''
                    else round(a.in_lat::numeric, 6) || ',' || round(a.in_lng::numeric, 6) end as in_location,
               oc_away(a.in_dist_m) as in_away, oc_away(a.out_dist_m) as out_away,
               case when a.check_out is null then '' when a.out_noloc then 'NO LOCATION' when a.location_removed then 'removed' when a.out_lat is null then ''
                    else round(a.out_lat::numeric, 6) || ',' || round(a.out_lng::numeric, 6) end as out_location
          from attendance a join employees e on e.id = a.employee_id
          cross join lateral oc_day_info(o.timezone, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, a.check_in, a.check_out) d
         where a.org_id = o.id and a.check_in >= m0 and a.check_in < m1) x), '[]'::jsonb),
    'visits', coalesce((select jsonb_agg(x order by x.t, x.name) from (
        select v.left_office_at t, e.name, to_char(v.left_office_at at time zone o.timezone, 'YYYY-MM-DD') as date,
               v.client_ref, v.client_name, v.client_contact, v.client_area, v.status,
               oc_tlabel(v.left_office_at, o.timezone) as left_office, oc_tlabel(v.arrived_at, o.timezone) as arrived,
               oc_tlabel(v.left_site_at, o.timezone) as left_site, oc_tlabel(v.back_at, o.timezone) as back,
               case when v.arrived_at is not null and v.left_site_at is not null then round(extract(epoch from v.left_site_at - v.arrived_at) / 60)::int end as on_site_min,
               case when v.back_at is not null then round(extract(epoch from v.back_at - v.left_office_at) / 60)::int end as total_min,
               v.work_done, v.work_detail, v.notes, v.ta,
               (v.lo_noloc or v.ar_noloc or v.ls_noloc or v.bk_noloc) as no_location,
               oc_away(v.lo_dist_m) as left_away, oc_away(v.bk_dist_m) as back_away
          from visits v join employees e on e.id = v.employee_id
         where v.org_id = o.id and v.left_office_at >= m0 and v.left_office_at < m1) x), '[]'::jsonb));
end $$;

-- Right now: who is in the office and who is out on a visit
create or replace function admin_today(p_org uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare o organizations;
begin
  o := oc_require_admin(p_org);
  return jsonb_build_object(
    'in_office', coalesce((select jsonb_agg(jsonb_build_object('name', e.name, 'since', oc_tlabel(a.check_in, o.timezone),
                    'kind', d.kind, 'late', d.late, 'no_location', a.in_noloc, 'away', oc_away(a.in_dist_m)) order by a.check_in)
        from attendance a join employees e on e.id = a.employee_id
        cross join lateral oc_day_info(o.timezone, e.duty_start, e.duty_end, e.off_days, e.grace_minutes, a.check_in, null) d
       where a.org_id = o.id and a.status = 'in' and a.check_in > now() - make_interval(hours => o.max_shift_hours)), '[]'::jsonb),
    'on_visit', coalesce((select jsonb_agg(jsonb_build_object('name', e.name, 'status', v.status, 'client_ref', v.client_ref,
                    'client_name', v.client_name, 'client_area', v.client_area, 'since', oc_tlabel(v.left_office_at, o.timezone)) order by v.left_office_at)
        from visits v join employees e on e.id = v.employee_id
       where v.org_id = o.id and v.status in ('left_office','arrived','left_site')
         and v.left_office_at > now() - make_interval(hours => o.max_trip_hours)), '[]'::jsonb),
    'not_in', coalesce((select jsonb_agg(e.name order by e.name) from employees e
       where e.org_id = o.id and e.active
         and not exists (select 1 from attendance a where a.employee_id = e.id
                          and (a.check_in at time zone o.timezone)::date = (now() at time zone o.timezone)::date)
         and not (extract(dow from now() at time zone o.timezone)::int = any(e.off_days))), '[]'::jsonb));
end $$;

-- =====================================================================
-- OWNER TOOL (run by you in the SQL editor; not callable by the app)
-- Create a client's office and link its admin (the admin must first be
-- added under Authentication > Users):
--   select oc_create_org('acme-dhaka', 'Acme Ltd, Dhaka', 'manager@acme.com');
-- =====================================================================
create or replace function oc_create_org(p_code text, p_name text, p_admin_email text)
returns uuid language plpgsql security definer set search_path = public, pg_temp as $$
declare v_org uuid; v_user uuid;
begin
  select id into v_user from auth.users where lower(email) = lower(btrim(p_admin_email));
  if v_user is null then raise exception 'No user with email %. Add them under Authentication > Users first.', p_admin_email; end if;
  insert into organizations (code, name) values (lower(btrim(p_code)), btrim(p_name)) returning id into v_org;
  insert into org_admins (org_id, user_id) values (v_org, v_user);
  return v_org;
end $$;

create or replace function oc_add_admin(p_code text, p_admin_email text)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
declare v_org uuid; v_user uuid;
begin
  select id into v_org from organizations where code = lower(btrim(p_code));
  select id into v_user from auth.users where lower(email) = lower(btrim(p_admin_email));
  if v_org is null or v_user is null then raise exception 'Office or user not found.'; end if;
  insert into org_admins (org_id, user_id) values (v_org, v_user) on conflict do nothing;
end $$;

-- ---------- permissions: nothing is callable except the API above ----------
revoke all on all tables in schema public from anon, authenticated;
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function staff_org(text)                                                                to anon, authenticated;
grant execute on function staff_state(text, uuid, text)                                                  to anon, authenticated;
grant execute on function staff_office(text, uuid, text, text, double precision, double precision, boolean) to anon, authenticated;
grant execute on function staff_visit(text, uuid, text, int, jsonb, double precision, double precision, boolean) to anon, authenticated;
grant execute on function admin_my_orgs()                          to authenticated;
grant execute on function admin_get_org(uuid)                      to authenticated;
grant execute on function admin_save_org(uuid, jsonb)              to authenticated;
grant execute on function admin_save_employee(uuid, uuid, jsonb)   to authenticated;
grant execute on function admin_set_pin(uuid, uuid, text)          to authenticated;
grant execute on function admin_month(uuid, text)                  to authenticated;
grant execute on function admin_today(uuid)                        to authenticated;
