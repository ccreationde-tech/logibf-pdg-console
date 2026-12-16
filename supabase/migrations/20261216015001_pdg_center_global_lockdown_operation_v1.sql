insert into public.pdg_center_operations
(center_code,operation_code,operation_name,operation_description,implementation_status,edge_function_slug,notes,display_order)
values
('SECURITE','GLOBAL_LOCKDOWN','Verrouillage général d’urgence',
 'Bloquer immédiatement les opérations administratives en cas de menace grave, tout en conservant la commande PDG de déverrouillage.',
 'IMPLEMENTEE','manage-pdg-global-lockdown',
 'Commande réservée au PDG avec double authentification et journalisation. En cas de verrouillage, les opérations administratives sont refusées côté serveur ; seul le tableau de contrôle et le déverrouillage restent accessibles. Le portail public n’est pas mis en maintenance par cette commande.',
 1)
on conflict (center_code,operation_code) do nothing;
