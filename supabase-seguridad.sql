-- =====================================================================
-- Órbita by Prodos · Seguridad de la base (RLS)
-- Cómo usarlo: Supabase > SQL Editor > New query > pegar TODO > Run.
-- Se puede correr más de una vez sin problema.
-- Para volver atrás: correr supabase-seguridad-deshacer.sql
--
-- Qué hace:
--  * Nadie sin sesión ve nada. Una persona dada de baja (baja:true) tampoco, aunque
--    siga existiendo su usuario en Authentication.
--  * Horas (logs): cada persona solo ve y escribe las suyas. Rocío ve todas.
--  * Datos de cobro (privado): cada persona los suyos; Rocío y Candela los de todas.
--  * Contraseñas de clientes (accesos): solo Rocío.
--  * Valor de los planes (planes): Rocío y Candela.
--  * Presencia (sesiones): cada persona la suya; Rocío todas.
--  * Avisos (notifs): cada persona los suyos y los que mandó.
--  * Nadie puede hacerse administradora ni cambiar su mail desde el navegador.
--
-- Importante: las tareas (tasks) las leen todas las personas del equipo, porque cada
-- tarea guarda su propio total de horas. Es la única excepción.
-- =====================================================================

-- 1) Funciones de ayuda: quién soy yo según mi mail de sesión
create or replace function public.me_id() returns text
language sql stable security definer set search_path = public as $$
  select id::text from public.team
   where lower(data->>'email') = lower(coalesce(auth.jwt()->>'email',''))
     and coalesce(data->>'baja','false') <> 'true'
   limit 1
$$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.team
   where lower(data->>'email') = lower(coalesce(auth.jwt()->>'email',''))
     and data->>'admin' = 'true'
     and coalesce(data->>'baja','false') <> 'true')
$$;

create or replace function public.is_gestor() returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin() or public.me_id() = 'candela'
$$;

grant execute on function public.me_id(), public.is_admin(), public.is_gestor() to authenticated;

-- 2) Sacar cualquier regla vieja (si quedó alguna que deja pasar a todos, anula las nuevas)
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

-- 3) Prender la seguridad en todas las tablas
alter table public.team     enable row level security;
alter table public.privado  enable row level security;
alter table public.fotos    enable row level security;
alter table public.clients  enable row level security;
alter table public.planes   enable row level security;
alter table public.accesos  enable row level security;
alter table public.tasks    enable row level security;
alter table public.logs     enable row level security;
alter table public.notifs   enable row level security;
alter table public.sesiones enable row level security;

grant select, insert, update, delete on all tables in schema public to authenticated;
revoke all on all tables in schema public from anon;

-- 4) Reglas
-- Equipo: lo lee todo el equipo; cada persona edita su ficha; Rocío y Candela editan a todas; borra Rocío
create policy team_ver    on public.team for select to authenticated using (public.me_id() is not null);
create policy team_nuevo  on public.team for insert to authenticated with check (public.is_gestor());
create policy team_editar on public.team for update to authenticated
  using (public.is_gestor() or id::text = public.me_id())
  with check (public.is_gestor() or id::text = public.me_id());
create policy team_borrar on public.team for delete to authenticated using (public.is_admin());

-- Cobro: cada persona lo suyo; Rocío y Candela todo
create policy privado_todo on public.privado for all to authenticated
  using (public.is_gestor() or id::text = public.me_id())
  with check (public.is_gestor() or id::text = public.me_id());

-- Fotos: las ve el equipo; cada una la suya; Rocío y Candela todas
create policy fotos_ver   on public.fotos for select to authenticated using (public.me_id() is not null);
create policy fotos_subir on public.fotos for all to authenticated
  using (public.is_gestor() or id::text = public.me_id())
  with check (public.is_gestor() or id::text = public.me_id());

-- Proyectos: los ve y edita el equipo; borrar, solo Rocío
create policy clients_ver    on public.clients for select to authenticated using (public.me_id() is not null);
create policy clients_nuevo  on public.clients for insert to authenticated with check (public.me_id() is not null);
create policy clients_editar on public.clients for update to authenticated
  using (public.me_id() is not null) with check (public.me_id() is not null);
create policy clients_borrar on public.clients for delete to authenticated using (public.is_admin());

-- Valor de los planes: Rocío y Candela
create policy planes_todo on public.planes for all to authenticated
  using (public.is_gestor()) with check (public.is_gestor());

-- Contraseñas de clientes: solo Rocío
create policy accesos_todo on public.accesos for all to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- Tareas: el equipo (ver nota arriba)
create policy tasks_todo on public.tasks for all to authenticated
  using (public.me_id() is not null) with check (public.me_id() is not null);

-- Horas: cada persona las suyas; Rocío todas
create policy logs_todo on public.logs for all to authenticated
  using (public.is_admin() or data->>'user' = public.me_id())
  with check (public.is_admin() or data->>'user' = public.me_id());

-- Avisos: cada persona los suyos (y los que ella misma mandó); puede crear avisos para otras
create policy notifs_ver    on public.notifs for select to authenticated
  using (public.is_admin() or data->>'to' = public.me_id() or data->>'by' = public.me_id());
create policy notifs_crear  on public.notifs for insert to authenticated
  with check (public.me_id() is not null);
create policy notifs_editar on public.notifs for update to authenticated
  using (public.is_admin() or data->>'to' = public.me_id() or data->>'by' = public.me_id())
  with check (public.me_id() is not null);
create policy notifs_borrar on public.notifs for delete to authenticated
  using (public.is_admin() or data->>'to' = public.me_id() or data->>'by' = public.me_id());

-- Presencia: cada persona la suya; Rocío todas
create policy sesiones_todo on public.sesiones for all to authenticated
  using (public.is_admin() or id::text = public.me_id())
  with check (public.is_admin() or id::text = public.me_id());

-- Tabla "registro" (si existe en tu base): solo Rocío
do $$
declare r record;
begin
  if to_regclass('public.registro') is not null then
    for r in select policyname from pg_policies where schemaname='public' and tablename='registro' loop
      execute format('drop policy %I on public.registro', r.policyname);
    end loop;
    alter table public.registro enable row level security;
    grant select, insert, update, delete on public.registro to authenticated;
    revoke all on public.registro from anon;
    create policy registro_todo on public.registro for all to authenticated
      using (public.is_admin()) with check (public.is_admin());
  end if;
end $$;

-- 5) Que nadie pueda hacerse administradora, darse de alta/baja ni cambiar mails desde el navegador
create or replace function public.team_proteger() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(auth.jwt()->>'role','') <> 'authenticated' then
    return new;                       -- SQL Editor / servicio: sin restricción
  end if;
  if public.is_admin() then
    return new;                       -- Rocío puede todo
  end if;
  if tg_op = 'INSERT' then
    new.data := (new.data::jsonb - 'admin' - 'baja');
  else
    new.data := jsonb_set(jsonb_set(new.data::jsonb, '{admin}', coalesce(old.data::jsonb->'admin','false'::jsonb)),
                          '{baja}',  coalesce(old.data::jsonb->'baja','false'::jsonb));
    if not public.is_gestor() then    -- solo Rocío y Candela cambian mails
      new.data := jsonb_set(new.data::jsonb, '{email}', coalesce(old.data::jsonb->'email','null'::jsonb));
    end if;
  end if;
  return new;
end $$;

drop trigger if exists team_proteger on public.team;
create trigger team_proteger before insert or update on public.team
  for each row execute function public.team_proteger();

-- 6) Control final: todas las tablas tienen que decir rowsecurity = true
select tablename as tabla, rowsecurity as seguridad_activa
from pg_tables where schemaname = 'public' order by tablename;
