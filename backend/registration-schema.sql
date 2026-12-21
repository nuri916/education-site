-- EDU 2.0 / draft schema. Do not apply to an unrelated project.
-- Requires a dedicated active Supabase project and email/password Auth.
begin;
create schema if not exists edu_private;
revoke all on schema edu_private from public;
grant usage on schema edu_private to authenticated;
create table public.edu_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null check (char_length(full_name) between 1 and 120),
  group_name text not null default '' check (char_length(group_name) <= 80),
  role text not null check (role in ('student','teacher')),
  teacher_approved boolean not null default false,
  created_at timestamptz not null default now(),
  check (role = 'teacher' or not teacher_approved)
);
alter table public.edu_profiles enable row level security;
revoke all on public.edu_profiles from public, anon, authenticated;
grant select on public.edu_profiles to authenticated;

-- The selected role is a request only. Teachers always require admin approval.
create function edu_private.edu_create_profile() returns trigger
language plpgsql security definer set search_path = '' as $$
declare requested text; n text; g text;
begin
  requested := case when new.raw_user_meta_data->>'requested_role' = 'teacher'
    then 'teacher' else 'student' end;
  n := left(btrim(coalesce(new.raw_user_meta_data->>'full_name','')),120);
  if n = '' then n := 'Жаңа пайдаланушы'; end if;
  g := left(btrim(coalesce(new.raw_user_meta_data->>'group_name','')),80);
  insert into public.edu_profiles(user_id,full_name,group_name,role,teacher_approved)
    values(new.id,n,g,requested,false);
  return new;
end $$;
revoke all on function edu_private.edu_create_profile() from public, anon, authenticated;
create trigger edu_on_auth_user_created after insert on auth.users
for each row execute function edu_private.edu_create_profile();

-- Authorization is based on a protected database row, never user metadata.
create function edu_private.edu_is_approved_teacher() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists(select 1 from public.edu_profiles
    where user_id = (select auth.uid()) and role = 'teacher' and teacher_approved)
$$;
revoke all on function edu_private.edu_is_approved_teacher() from public, anon, authenticated;
grant execute on function edu_private.edu_is_approved_teacher() to authenticated;

create policy edu_read_self on public.edu_profiles
for select to authenticated using ((select auth.uid()) = user_id);
create policy edu_teacher_read_students on public.edu_profiles
for select to authenticated using (role = 'student' and (select edu_private.edu_is_approved_teacher()));

-- No browser-side INSERT/UPDATE/DELETE on profiles. The administrator
-- approves verified teacher accounts through a trusted admin workflow.
-- Before release, test RLS with two students, an unapproved teacher and
-- an approved teacher; configure confirmation email and production URLs.
commit;
