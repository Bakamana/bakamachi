-- ============================================================================
-- bakamachi · Финальная облачная схема БД (PostgreSQL / Supabase)
-- Включает таблицы, индексы, триггеры, Row Level Security (RLS),
-- политики Supabase Storage и публикацию Realtime.
-- ============================================================================

create extension if not exists pgcrypto;

-- 1. Тайтлы (включая обложку главной страницы)
create table if not exists titles (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  cover_url text,              -- публичный или подписанный URL в Object Storage
  cover_storage_key text,      -- ключ файла в бакете для замены/удаления
  cover_updated_by uuid,
  cover_updated_at timestamptz,
  created_at timestamptz not null default now()
);

-- 2. Участники команды (профили и роли)
create table if not exists members (
  id uuid primary key default gen_random_uuid(),
  display_name text not null unique,
  roles text[] not null default '{}', -- admin, scout, cleaner, translator, typesetter, publisher
  xp integer not null default 0 check (xp >= 0),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

-- 3. Карточки глав (Канбан-пайплайн + оптимистичная блокировка)
create table if not exists chapters (
  id uuid primary key default gen_random_uuid(),
  title_id uuid not null references titles(id) on delete cascade,
  number integer not null check (number > 0),
  stage smallint not null default 0 check (stage between 0 and 4),
  due_date date,
  source_url text,
  source_url_norm text,        -- нормализованный URL для антидубля
  clean_ready boolean not null default false,
  translation_ready boolean not null default false,
  scout_id uuid references members(id),
  cleaner_id uuid references members(id),
  translator_id uuid references members(id),
  typesetter_id uuid references members(id),
  publisher_id uuid references members(id),
  paid_stages smallint[] not null default '{}',
  version integer not null default 1,
  updated_at timestamptz not null default now(),
  unique (title_id, number)
);

-- 4. Метаданные файлов в облачном хранилище (S3 / R2 / Supabase Storage)
create table if not exists files (
  id uuid primary key default gen_random_uuid(),
  chapter_id uuid not null references chapters(id) on delete cascade,
  stage_index smallint not null check (stage_index between 0 and 4),
  uploaded_by uuid references members(id),
  file_name text not null,
  storage_key text not null unique,
  mime_type text not null,
  size_bytes bigint not null check (size_bytes > 0),
  saved_bytes bigint not null default 0,
  is_archived boolean not null default false,
  sha256 text,
  phash text,
  created_at timestamptz not null default now()
);

-- 5. Комментарии к главам и файлам
create table if not exists comments (
  id uuid primary key default gen_random_uuid(),
  chapter_id uuid not null references chapters(id) on delete cascade,
  file_id uuid references files(id) on delete set null, -- опционально: привязка к конкретному файлу
  author_id uuid not null references members(id),
  parent_id uuid references comments(id) on delete cascade, -- ветка ответов (опционально)
  body text not null check (char_length(trim(body)) > 0),
  is_edited boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 6. Лента активности и аудит
create table if not exists events (
  id uuid primary key default gen_random_uuid(),
  title_id uuid references titles(id) on delete cascade,
  chapter_id uuid references chapters(id) on delete set null,
  actor_id uuid references members(id),
  message text not null,
  created_at timestamptz not null default now()
);

-- Индексы производительности и антидубля
create index if not exists idx_chapters_title_stage on chapters(title_id, stage);
create index if not exists idx_chapters_url_norm on chapters(source_url_norm) where source_url_norm is not null;
create index if not exists idx_files_chapter on files(chapter_id);
create index if not exists idx_files_sha256 on files(sha256) where sha256 is not null;
create index if not exists idx_comments_chapter_created on comments(chapter_id, created_at);
create index if not exists idx_events_title_created on events(title_id, created_at desc);

-- ============================================================================
-- Автообновление updated_at и защита целостности (последний администратор)
-- ============================================================================

create or replace function public.touch_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists trg_chapters_updated_at on chapters;
create trigger trg_chapters_updated_at
before update on chapters
for each row execute function public.touch_updated_at();

drop trigger if exists trg_comments_updated_at on comments;
create trigger trg_comments_updated_at
before update on comments
for each row execute function public.touch_updated_at();

create or replace function public.prevent_last_admin_removal()
returns trigger
language plpgsql
as $$
begin
  if ('admin' = any(old.roles)) and old.is_active then
    if (tg_op = 'DELETE') or (not new.is_active) or (not ('admin' = any(new.roles))) then
      if not exists (
        select 1 from members
        where id <> old.id and is_active = true and ('admin' = any(roles))
      ) then
        raise exception 'Нельзя удалить или лишить прав последнего активного администратора';
      end if;
    end if;
  end if;
  if tg_op = 'DELETE' then
    return old;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_protect_last_admin on members;
create trigger trg_protect_last_admin
before update or delete on members
for each row execute function public.prevent_last_admin_removal();

-- ============================================================================
-- Row Level Security (RLS) и проверка ролей по JWT-клейму member_id
-- ============================================================================

create or replace function public.current_member_id()
returns uuid
language sql
stable
as $$
  select nullif(current_setting('request.jwt.claims', true)::jsonb ->> 'member_id', '')::uuid;
$$;

create or replace function public.current_member_has_role(required_role text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.members
    where id = public.current_member_id()
      and is_active = true
      and (required_role = any(roles) or 'admin' = any(roles))
  );
$$;

alter table titles enable row level security;
alter table members enable row level security;
alter table chapters enable row level security;
alter table files enable row level security;
alter table comments enable row level security;
alter table events enable row level security;

-- Чтение данных доступно авторизованным активным участникам команды
drop policy if exists titles_read_team on titles;
create policy titles_read_team on titles for select
  using (exists (select 1 from members where id = public.current_member_id() and is_active));

-- Создание/изменение тайтлов и кастомной обложки (СТ-06) — строго только администраторам
drop policy if exists titles_write_admin on titles;
create policy titles_write_admin on titles for all
  using (public.current_member_has_role('admin'))
  with check (public.current_member_has_role('admin'));

drop policy if exists members_read_team on members;
create policy members_read_team on members for select
  using (exists (select 1 from members m where m.id = public.current_member_id() and m.is_active));

drop policy if exists members_write_admin on members;
create policy members_write_admin on members for all
  using (public.current_member_has_role('admin'))
  with check (public.current_member_has_role('admin'));

drop policy if exists chapters_read_team on chapters;
create policy chapters_read_team on chapters for select
  using (exists (select 1 from members where id = public.current_member_id() and is_active));

drop policy if exists chapters_insert_scout_or_admin on chapters;
create policy chapters_insert_scout_or_admin on chapters for insert
  with check (public.current_member_has_role('scout'));

drop policy if exists chapters_update_team on chapters;
create policy chapters_update_team on chapters for update
  using (exists (select 1 from members where id = public.current_member_id() and is_active));

drop policy if exists chapters_delete_admin on chapters;
create policy chapters_delete_admin on chapters for delete
  using (public.current_member_has_role('admin'));

drop policy if exists files_read_team on files;
create policy files_read_team on files for select
  using (exists (select 1 from members where id = public.current_member_id() and is_active));

drop policy if exists files_insert_team on files;
create policy files_insert_team on files for insert
  with check (uploaded_by = public.current_member_id() or public.current_member_has_role('admin'));

drop policy if exists files_modify_admin on files;
create policy files_modify_admin on files for update
  using (public.current_member_has_role('admin'));

drop policy if exists files_delete_admin_or_owner on files;
create policy files_delete_admin_or_owner on files for delete
  using (public.current_member_has_role('admin') or uploaded_by = public.current_member_id());

-- Комментарии (СТ-07): добавление любым активным участником, редактирование/удаление автором или админом
drop policy if exists comments_read_team on comments;
create policy comments_read_team on comments for select
  using (exists (select 1 from members where id = public.current_member_id() and is_active));

drop policy if exists comments_insert_own on comments;
create policy comments_insert_own on comments for insert
  with check (
    author_id = public.current_member_id()
    and exists (select 1 from members where id = public.current_member_id() and is_active)
  );

drop policy if exists comments_update_own_or_admin on comments;
create policy comments_update_own_or_admin on comments for update
  using (author_id = public.current_member_id() or public.current_member_has_role('admin'))
  with check (author_id = public.current_member_id() or public.current_member_has_role('admin'));

drop policy if exists comments_delete_own_or_admin on comments;
create policy comments_delete_own_or_admin on comments for delete
  using (author_id = public.current_member_id() or public.current_member_has_role('admin'));

drop policy if exists events_read_team on events;
create policy events_read_team on events for select
  using (exists (select 1 from members where id = public.current_member_id() and is_active));

drop policy if exists events_insert_team on events;
create policy events_insert_team on events for insert
  with check (exists (select 1 from members where id = public.current_member_id() and is_active));

drop policy if exists events_update_admin on events;
create policy events_update_admin on events for update
  using (public.current_member_has_role('admin'));

-- ============================================================================
-- Supabase Storage Bucket & Realtime Publication
-- ============================================================================

do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'storage') then
    insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
    values (
      'bakamachi',
      'bakamachi',
      false,
      52428800,
      array['image/jpeg', 'image/png', 'image/webp', 'text/plain', 'application/zip', 'application/gzip']
    )
    on conflict (id) do nothing;
  end if;
end $$;

do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin
      alter publication supabase_realtime add table titles, members, chapters, files, comments, events;
    exception when duplicate_object then
      null;
    end;
  end if;
end $$;
