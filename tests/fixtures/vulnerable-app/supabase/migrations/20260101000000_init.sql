-- Profils : RLS activée, politique par utilisateur (correct).
create table public.profiles (
  id uuid primary key references auth.users,
  display_name text
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles
  for select using (auth.uid() = id);

-- Faille : table sans RLS, lisible avec la clé anon.
create table public.invoices (
  id bigint generated always as identity primary key,
  customer_email text,
  amount numeric
);

-- Faille : politique d'écriture ouverte à tous.
create table public.comments (id bigint primary key, body text);
alter table public.comments enable row level security;
create policy "anyone can write" on public.comments
  for insert to anon with check (true);
