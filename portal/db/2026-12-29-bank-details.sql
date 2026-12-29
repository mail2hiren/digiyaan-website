-- Bank details for salary payments.
-- Each person can see and edit only their own row. Admins can see every row and mark it checked,
-- but cannot change someone else's account number. Managers have no access.
begin;

create table public.bank_details (
  user_id        uuid primary key references public.profiles(id) on delete cascade,
  account_holder text not null check (length(btrim(account_holder)) between 2 and 100),
  bank_name      text not null check (length(btrim(bank_name)) between 2 and 100),
  account_number text not null check (account_number ~ '^[0-9]{9,18}$'),
  ifsc           text not null check (ifsc ~ '^[A-Z]{4}0[A-Z0-9]{6}$'),
  account_type   text not null default 'Savings' check (account_type in ('Savings','Salary','Current')),
  updated_at     timestamptz not null default now(),
  checked_at     timestamptz,
  checked_by     uuid references public.profiles(id) on delete set null
);

alter table public.bank_details enable row level security;
revoke all on public.bank_details from anon, authenticated;
grant select, insert, update on public.bank_details to authenticated;

create policy p_active_only on public.bank_details as restrictive for all to authenticated
  using (public.is_active()) with check (public.is_active());
create policy p_bank_read on public.bank_details for select to authenticated
  using (user_id = auth.uid() or public.is_admin());
create policy p_bank_ins on public.bank_details for insert to authenticated
  with check (user_id = auth.uid());
create policy p_bank_upd on public.bank_details for update to authenticated
  using (user_id = auth.uid() or public.is_admin())
  with check (user_id = auth.uid() or public.is_admin());

-- Any change to the details clears the "checked" mark, so a changed account is always looked at again.
create or replace function public.guard_bank_details() returns trigger
language plpgsql security definer set search_path to 'public' as $$
declare changed boolean;
begin
  if tg_op = 'INSERT' then
    new.updated_at := now(); new.checked_at := null; new.checked_by := null;
    return new;
  end if;
  new.user_id := old.user_id;
  changed := (new.account_holder, new.bank_name, new.account_number, new.ifsc, new.account_type)
             is distinct from (old.account_holder, old.bank_name, old.account_number, old.ifsc, old.account_type);
  if changed then
    if auth.uid() is distinct from old.user_id then
      raise exception 'Only the employee can change their own bank details';
    end if;
    new.updated_at := now(); new.checked_at := null; new.checked_by := null;
  else
    new.updated_at := old.updated_at;
    if new.checked_at is distinct from old.checked_at or new.checked_by is distinct from old.checked_by then
      if not public.is_admin() then raise exception 'Only an admin can mark bank details as checked'; end if;
      if new.checked_at is null then new.checked_by := null;
      else new.checked_at := now(); new.checked_by := auth.uid(); end if;
    end if;
  end if;
  return new;
end $$;
revoke all on function public.guard_bank_details() from public, anon, authenticated;

create trigger trg_guard_bank before insert or update on public.bank_details
  for each row execute function public.guard_bank_details();

commit;
