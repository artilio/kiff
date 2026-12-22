-- KIFF : à coller en une fois dans Supabase > SQL Editor > Run
create extension if not exists http with schema extensions;

create table public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null check (char_length(username) between 2 and 24),
  lastfm text check (lastfm ~ '^[A-Za-z][A-Za-z0-9_-]{1,39}$'),
  at timestamptz not null default now());
create unique index profiles_username on public.profiles(lower(username));

create table public.songs(
  id text primary key check (char_length(id) <= 40),
  title text not null check (char_length(title) <= 300),
  artist text not null check (char_length(artist) <= 300),
  art text not null default '' check (art = '' or art like 'https://%'),
  preview text not null default '' check (preview = '' or preview like 'https://%'),
  url text not null check (url like 'https://music.apple.com/%'),
  at timestamptz not null default now());

create table public.posts(
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  song_id text not null references public.songs(id),
  text text not null default '' check (char_length(text) <= 500),
  at timestamptz not null default now());

create table public.library(
  user_id uuid not null references public.profiles(id) on delete cascade,
  song_id text not null references public.songs(id),
  kind text not null check (kind in ('playlist','discovery')),
  via uuid references public.profiles(id) on delete set null,
  at timestamptz not null default now(),
  primary key(user_id, song_id, kind));

create table public.reviews(
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  song_id text not null references public.songs(id),
  text text not null default '' check (char_length(text) <= 500),
  lyric text not null default '' check (char_length(lyric) <= 160),
  at timestamptz not null default now(),
  check (text <> '' or lyric <> ''));

create table public.ratings(
  user_id uuid not null references public.profiles(id) on delete cascade,
  song_id text not null references public.songs(id),
  stars int not null check (stars between 1 and 5),
  at timestamptz not null default now(),
  primary key(user_id, song_id));

create table public.likes(
  user_id uuid not null references public.profiles(id) on delete cascade,
  post_id uuid not null references public.posts(id) on delete cascade,
  at timestamptz not null default now(),
  primary key(user_id, post_id));

create table public.plays(
  user_id uuid not null references public.profiles(id) on delete cascade,
  song_id text not null references public.songs(id),
  n int not null default 1 check (n > 0),
  at timestamptz not null default now(),
  primary key(user_id, song_id));

-- Le code du groupe, visible des membres seulement
create schema if not exists private;
create table private.settings(code text not null);
insert into private.settings values (upper(substr(md5(gen_random_uuid()::text), 1, 8)));

create function private.is_member() returns boolean language sql stable security definer set search_path = '' as
$$ select exists(select 1 from public.profiles where id = (select auth.uid())) $$;
grant usage on schema private to authenticated;
revoke all on function private.is_member() from public;
grant execute on function private.is_member() to authenticated;

create function public.join_group(p_code text, p_username text) returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'not_signed_in'; end if;
  -- La toute première personne inscrite n'a pas besoin de code
  if exists(select 1 from public.profiles)
     and not exists(select 1 from private.settings where code = upper(trim(p_code))) then
    perform pg_sleep(1);
    raise exception 'bad_code';
  end if;
  insert into public.profiles(id, username) values (auth.uid(), trim(p_username));
end $$;

create function public.invite_code() returns text language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_member() then return null; end if;
  return (select code from private.settings limit 1);
end $$;

-- Recherche Apple passée par le serveur, si le téléphone la bloque
create function public.apple_search(q text, cc text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare u text; id text;
begin
  if not private.is_member() or cc !~ '^[a-z]{2}$' then return '{"results":[]}'; end if;
  id := substring(q from '^id:([0-9]{1,20})$');
  u := case when id is not null then 'https://itunes.apple.com/lookup?entity=song&limit=60&country=' || cc || '&id=' || id
    else 'https://itunes.apple.com/search?media=music&entity=song&limit=20&country=' || cc || '&term=' || extensions.urlencode(left(q, 100)::varchar) end;
  return (select content::jsonb from extensions.http_get(u::varchar));
end $$;

revoke all on function public.join_group(text,text), public.invite_code(), public.apple_search(text,text) from public, anon;
grant execute on function public.join_group(text,text), public.invite_code(), public.apple_search(text,text) to authenticated;

-- Règles : seuls les membres lisent, et chacun n'écrit que sous son nom
do $$ declare t text; begin
  foreach t in array array['profiles','songs','posts','library','reviews','ratings','likes','plays'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select on public.%I to authenticated', t);
    execute format('create policy lire on public.%I for select to authenticated using ((select private.is_member()))', t);
  end loop;
  foreach t in array array['posts','library','reviews','ratings','likes','plays'] loop
    execute format('grant insert, update, delete on public.%I to authenticated', t);
    execute format('create policy ajouter on public.%I for insert to authenticated with check (user_id = (select auth.uid()) and (select private.is_member()))', t);
    execute format('create policy modifier on public.%I for update to authenticated using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()))', t);
    execute format('create policy effacer on public.%I for delete to authenticated using (user_id = (select auth.uid()))', t);
  end loop;
end $$;
grant insert on public.songs to authenticated;
create policy ajouter on public.songs for insert to authenticated with check ((select private.is_member()));
grant update(lastfm) on public.profiles to authenticated;
create policy modifier on public.profiles for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));
