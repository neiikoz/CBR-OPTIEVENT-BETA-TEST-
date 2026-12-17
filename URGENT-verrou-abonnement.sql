-- 26 : verrou des colonnes d'abonnement. FAILLE CORRIGÉE : avant, tout administrateur d'une entreprise pouvait modifier lui-même
-- son pack, son statut et sa date d'abonnement (règle RLS « c_admin » sur toute la ligne). Désormais seuls l'administrateur de la
-- plateforme (via les fonctions platform_*) ou l'éditeur SQL de Supabase peuvent changer ces colonnes.
create or replace function protect_company_plan() returns trigger language plpgsql as $$
begin
  if auth.uid() is not null and not am_platform_admin()
     and (new.plan is distinct from old.plan or new.plan_status is distinct from old.plan_status
          or new.plan_until is distinct from old.plan_until or new.featured is distinct from old.featured) then
    raise exception 'non autorisé : l''abonnement ne se modifie pas depuis l''appli';
  end if;
  return new;
end $$;
drop trigger if exists t_protect_company_plan on companies;
create trigger t_protect_company_plan before update on companies for each row execute function protect_company_plan();
notify pgrst, 'reload schema';
