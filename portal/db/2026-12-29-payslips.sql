-- Payslips. Pay setup and company details: admin only. Payslips: admin, plus each person's own once issued.
begin;

create table public.payroll_company (
  id smallint primary key default 1 check (id = 1),
  name text not null,
  address text not null default ''
);
insert into public.payroll_company (name) values ('Digiyaan Technologies Private Limited');

create table public.pay_setup (
  user_id      uuid primary key references public.profiles(id) on delete cascade,
  pay_type     text not null default 'salary' check (pay_type in ('salary','contract')),
  annual_pay   numeric(12,2) not null check (annual_pay > 0),
  pay_start    date not null,
  pt_rule      text not null default 'men' check (pt_rule in ('men','women','none')),
  other_income numeric(12,2) not null default 0 check (other_income >= 0),
  other_tds    numeric(12,2) not null default 0 check (other_tds >= 0),
  updated_at   timestamptz not null default now()
);

create table public.payslips (
  id           bigint generated always as identity primary key,
  user_id      uuid not null references public.profiles(id) on delete restrict,
  month        date not null check (extract(day from month) = 1),
  pay_type     text not null check (pay_type in ('salary','contract')),
  person_name  text not null,
  designation  text not null default '',
  company_name text not null,
  company_address text not null default '',
  bank_last4   text not null default '',
  month_days   integer not null check (month_days between 28 and 31),
  paid_days    numeric(4,1) not null check (paid_days >= 0 and paid_days <= month_days),
  basic        numeric(12,2) not null default 0 check (basic >= 0),
  hra          numeric(12,2) not null default 0 check (hra >= 0),
  special      numeric(12,2) not null default 0 check (special >= 0),
  fee          numeric(12,2) not null default 0 check (fee >= 0),
  extra        numeric(12,2) not null default 0 check (extra >= 0),
  extra_note   text not null default '',
  prof_tax     numeric(12,2) not null default 0 check (prof_tax >= 0),
  tds          numeric(12,2) not null default 0 check (tds >= 0),
  other_ded    numeric(12,2) not null default 0 check (other_ded >= 0),
  other_note   text not null default '',
  gross        numeric(12,2) generated always as (basic + hra + special + fee + extra) stored,
  net          numeric(12,2) generated always as (basic + hra + special + fee + extra - prof_tax - tds - other_ded) stored,
  status       text not null default 'draft' check (status in ('draft','issued')),
  issued_at    timestamptz,
  created_at   timestamptz not null default now(),
  unique (user_id, month),
  check (basic + hra + special + fee + extra - prof_tax - tds - other_ded >= 0)
);

alter table public.payroll_company enable row level security;
alter table public.pay_setup enable row level security;
alter table public.payslips enable row level security;
revoke all on public.payroll_company, public.pay_setup, public.payslips from anon, authenticated;
grant select, update on public.payroll_company to authenticated;
grant select, insert, update on public.pay_setup to authenticated;
grant select, insert, update, delete on public.payslips to authenticated;

create policy p_active_only on public.payroll_company as restrictive for all to authenticated using (public.is_active()) with check (public.is_active());
create policy p_active_only on public.pay_setup as restrictive for all to authenticated using (public.is_active()) with check (public.is_active());
create policy p_active_only on public.payslips as restrictive for all to authenticated using (public.is_active()) with check (public.is_active());
create policy p_company_admin on public.payroll_company for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy p_setup_admin on public.pay_setup for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy p_slip_admin on public.payslips for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy p_slip_own on public.payslips for select to authenticated using (user_id = auth.uid() and status = 'issued');

-- An issued payslip is locked: it must be withdrawn (back to draft) before it can be changed or deleted.
create or replace function public.guard_payslip() returns trigger
language plpgsql security definer set search_path to 'public' as $$
begin
  if tg_op = 'DELETE' then
    if old.status = 'issued' then raise exception 'Withdraw this payslip before deleting it'; end if;
    return old;
  end if;
  if tg_op = 'UPDATE' and old.status = 'issued' and new.status = 'issued' then
    raise exception 'Withdraw this payslip before changing it';
  end if;
  new.issued_at := case when new.status = 'issued' then now() end;
  return new;
end $$;
revoke all on function public.guard_payslip() from public, anon, authenticated;
create trigger trg_guard_payslip before insert or update or delete on public.payslips
  for each row execute function public.guard_payslip();

commit;
