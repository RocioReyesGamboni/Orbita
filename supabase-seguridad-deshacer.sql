-- Vuelve la base a como estaba antes de supabase-seguridad.sql (sin reglas de acceso).
-- Usalo solo si algo no funciona y necesitás volver atrás mientras lo revisamos.
drop trigger if exists team_proteger on public.team;
do $$
declare r record;
begin
  for r in select schemaname, tablename, policyname from pg_policies
           where schemaname = 'public'
             and tablename in ('team','privado','fotos','clients','planes','accesos','tasks','logs','notifs','sesiones')
  loop
    execute format('drop policy %I on %I.%I', r.policyname, r.schemaname, r.tablename);
  end loop;
end $$;
alter table public.team     disable row level security;
alter table public.privado  disable row level security;
alter table public.fotos    disable row level security;
alter table public.clients  disable row level security;
alter table public.planes   disable row level security;
alter table public.accesos  disable row level security;
alter table public.tasks    disable row level security;
alter table public.logs     disable row level security;
alter table public.notifs   disable row level security;
alter table public.sesiones disable row level security;
do $$
declare r record;
begin
  if to_regclass('public.registro') is not null then
    for r in select policyname from pg_policies where schemaname='public' and tablename='registro' loop
      execute format('drop policy %I on public.registro', r.policyname);
    end loop;
    alter table public.registro disable row level security;
  end if;
end $$;
