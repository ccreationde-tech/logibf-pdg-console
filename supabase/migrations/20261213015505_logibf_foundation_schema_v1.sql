
-- LOGIBF foundation schema v1.0
-- All client access remains closed until role-specific RLS policies are reviewed.
create extension if not exists pgcrypto;

create table public.user_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  phone text,
  email text,
  avatar_path text,
  city text,
  account_status text not null default 'ACTIF'
    check (account_status in ('ACTIF','EN_ATTENTE','SUSPENDU','BLOQUE','FERME')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.user_role_assignments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  role_code text not null check (role_code in (
    'CLIENT','PROPRIETAIRE','AGENCE','AGENT_IMMOBILIER','AGENT_TERRAIN',
    'PARTENAIRE_SERVICES','PARTENAIRE_COMMERCIAL','DIRECTEUR_OPERATIONS',
    'ADMINISTRATEUR','SPECIALISTE','PROFESSIONNEL','PDG_FONDATEUR'
  )),
  assigned_by uuid references auth.users(id) on delete set null,
  is_active boolean not null default true,
  assigned_at timestamptz not null default now(),
  revoked_at timestamptz,
  unique (user_id, role_code)
);

create table public.agencies (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id),
  legal_name text not null,
  trade_name text,
  phone text,
  email text,
  city text,
  address text,
  rccm text,
  ifu text,
  authorization_reference text,
  logo_path text,
  verification_status text not null default 'A_VERIFIER'
    check (verification_status in ('A_VERIFIER','EN_EXAMEN','VERIFIEE','REFUSEE','SUSPENDUE')),
  account_status text not null default 'EN_ATTENTE'
    check (account_status in ('ACTIF','EN_ATTENTE','SUSPENDU','FERME')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.agency_members (
  id uuid primary key default gen_random_uuid(),
  agency_id uuid not null references public.agencies(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role_in_agency text not null check (role_in_agency in ('GESTIONNAIRE','AGENT','COMMERCIAL','LECTURE')),
  permissions jsonb not null default '{}'::jsonb,
  is_active boolean not null default true,
  invited_by uuid references auth.users(id) on delete set null,
  invited_at timestamptz not null default now(),
  accepted_at timestamptz,
  unique (agency_id, user_id)
);

create table public.agency_invitations (
  id uuid primary key default gen_random_uuid(),
  agency_id uuid not null references public.agencies(id) on delete cascade,
  invited_email text not null,
  role_in_agency text not null check (role_in_agency in ('GESTIONNAIRE','AGENT','COMMERCIAL','LECTURE')),
  permissions jsonb not null default '{}'::jsonb,
  token_hash text not null unique,
  invited_by uuid not null references auth.users(id),
  expires_at timestamptz not null,
  accepted_by uuid references auth.users(id) on delete set null,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.listings (
  id uuid primary key default gen_random_uuid(),
  listing_code text not null unique,
  advertiser_user_id uuid not null references auth.users(id),
  agency_id uuid references public.agencies(id) on delete restrict,
  assigned_member_user_id uuid references auth.users(id) on delete set null,
  property_type text not null check (property_type in ('MAISON','APPARTEMENT','STUDIO','CHAMBRE','BOUTIQUE','LOCAL_COMMERCIAL','TERRAIN','AUTRE')),
  transaction_type text not null check (transaction_type in ('LOCATION','VENTE')),
  title text not null,
  description text,
  country_code text not null default 'BF',
  city text not null,
  sector text,
  neighborhood text,
  address_hint text,
  latitude numeric(10,7),
  longitude numeric(10,7),
  price_fcfa bigint not null check (price_fcfa >= 0),
  bedrooms integer check (bedrooms is null or bedrooms >= 0),
  bathrooms integer check (bathrooms is null or bathrooms >= 0),
  courtyard_type text check (courtyard_type is null or courtyard_type in ('COMMUNE','PRIVEE','AUCUNE')),
  availability_status text not null default 'DISPONIBLE'
    check (availability_status in ('DISPONIBLE','NEGOCIATION','LOUE','VENDU','SUSPENDU','ARCHIVE')),
  moderation_status text not null default 'EN_ATTENTE'
    check (moderation_status in ('BROUILLON','EN_ATTENTE','CORRECTION_DEMANDEE','PUBLIEE','REFUSEE','SUSPENDUE','ARCHIVEE')),
  moderated_by uuid references auth.users(id) on delete set null,
  moderated_at timestamptz,
  moderation_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.listing_photos (
  id uuid primary key default gen_random_uuid(),
  listing_id uuid not null references public.listings(id) on delete cascade,
  storage_path text not null,
  photo_category text not null check (photo_category in ('EXTERIEUR','PORTAIL_ENTREE','COUR','INTERIEUR','AUTRE')),
  display_order integer not null default 0,
  moderation_status text not null default 'EN_ATTENTE'
    check (moderation_status in ('EN_ATTENTE','APPROUVEE','REFUSEE')),
  created_at timestamptz not null default now(),
  unique (listing_id, storage_path)
);

create table public.contact_requests (
  id uuid primary key default gen_random_uuid(),
  listing_id uuid not null references public.listings(id) on delete restrict,
  client_user_id uuid not null references auth.users(id),
  advertiser_user_id uuid not null references auth.users(id),
  channel text not null default 'APP' check (channel in ('APP','TELEPHONE','WHATSAPP')),
  message text,
  request_status text not null default 'NOUVELLE'
    check (request_status in ('NOUVELLE','EN_COURS','RENDEZ_VOUS','TERMINEE','ANNULEE','LITIGE')),
  result_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.appointments (
  id uuid primary key default gen_random_uuid(),
  contact_request_id uuid not null references public.contact_requests(id) on delete cascade,
  listing_id uuid not null references public.listings(id) on delete restrict,
  client_user_id uuid not null references auth.users(id),
  advertiser_user_id uuid not null references auth.users(id),
  scheduled_at timestamptz not null,
  appointment_status text not null default 'PROPOSE'
    check (appointment_status in ('PROPOSE','CONFIRME','REPORTE','ANNULE','EFFECTUE','ABSENT')),
  notes text,
  created_at timestamptz not null default now()
);

create table public.conversations (
  id uuid primary key default gen_random_uuid(),
  listing_id uuid references public.listings(id) on delete set null,
  participant_one uuid not null references auth.users(id),
  participant_two uuid not null references auth.users(id),
  created_at timestamptz not null default now(),
  last_message_at timestamptz,
  check (participant_one <> participant_two),
  unique (listing_id, participant_one, participant_two)
);

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  sender_user_id uuid not null references auth.users(id),
  message_text text not null check (length(trim(message_text)) between 1 and 5000),
  attachment_path text,
  read_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.agency_subscriptions (
  id uuid primary key default gen_random_uuid(),
  agency_id uuid not null references public.agencies(id) on delete restrict,
  plan_code text not null check (plan_code in ('STARTER','BUSINESS','PREMIUM','AGENCE_PLUS')),
  monthly_price_fcfa bigint check (monthly_price_fcfa is null or monthly_price_fcfa >= 0),
  starts_at timestamptz,
  ends_at timestamptz,
  subscription_status text not null default 'EN_ATTENTE'
    check (subscription_status in ('EN_ATTENTE','ACTIVE','EXPIREE','SUSPENDUE','ANNULEE')),
  created_at timestamptz not null default now()
);

create table public.owner_contribution_records (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id),
  portfolio_rent_total_fcfa bigint not null default 0 check (portfolio_rent_total_fcfa >= 0),
  property_count integer not null default 0 check (property_count >= 0),
  rate_percent numeric(5,2) not null check (rate_percent in (0,3,5,10)),
  amount_due_fcfa bigint not null default 0 check (amount_due_fcfa >= 0),
  amount_paid_fcfa bigint not null default 0 check (amount_paid_fcfa >= 0),
  billing_basis text not null default 'A_CONFIRMER'
    check (billing_basis in ('PAIEMENT_UNIQUE','MENSUEL','A_CONFIRMER')),
  payment_status text not null default 'EN_ATTENTE'
    check (payment_status in ('EN_ATTENTE','PARTIEL','PAYE','ANNULE','REMBOURSE')),
  created_at timestamptz not null default now()
);

create table public.payment_transactions (
  id uuid primary key default gen_random_uuid(),
  payer_user_id uuid not null references auth.users(id),
  agency_id uuid references public.agencies(id) on delete restrict,
  subscription_id uuid references public.agency_subscriptions(id) on delete restrict,
  owner_contribution_id uuid references public.owner_contribution_records(id) on delete restrict,
  provider text not null check (provider in ('ORANGE_MONEY','MOOV_MONEY','TELECEL_MONEY','WAVE','CARD','AUTRE')),
  amount_fcfa bigint not null check (amount_fcfa > 0),
  currency text not null default 'XOF' check (currency = 'XOF'),
  transaction_status text not null default 'INITIEE'
    check (transaction_status in ('INITIEE','EN_ATTENTE','CONFIRMEE','ECHOUEE','ANNULEE','REMBOURSEE')),
  provider_reference text,
  idempotency_key text not null unique,
  confirmed_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.internal_missions (
  id uuid primary key default gen_random_uuid(),
  assigned_to uuid references auth.users(id) on delete set null,
  created_by uuid not null references auth.users(id),
  mission_type text not null,
  title text not null,
  description text,
  city text,
  sector text,
  listing_id uuid references public.listings(id) on delete set null,
  mission_status text not null default 'A_ATTRIBUER'
    check (mission_status in ('A_ATTRIBUER','ATTRIBUEE','EN_COURS','EN_ATTENTE','TERMINEE','ANNULEE')),
  due_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.claims (
  id uuid primary key default gen_random_uuid(),
  created_by uuid not null references auth.users(id),
  listing_id uuid references public.listings(id) on delete set null,
  subject text not null,
  description text not null,
  evidence_paths text[] not null default '{}',
  claim_status text not null default 'NOUVELLE'
    check (claim_status in ('NOUVELLE','EN_EXAMEN','EN_ATTENTE','RESOLUE','REJETEE')),
  priority text not null default 'NORMALE'
    check (priority in ('BASSE','NORMALE','HAUTE','URGENTE')),
  assigned_to uuid references auth.users(id) on delete set null,
  resolution_note text,
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);

create table public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  notification_type text not null,
  title text not null,
  body text,
  payload jsonb not null default '{}'::jsonb,
  read_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.partners (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id),
  partner_type text not null check (partner_type in ('SERVICES','COMMERCIAL')),
  business_name text not null,
  contact_phone text,
  city text,
  verification_status text not null default 'A_VERIFIER'
    check (verification_status in ('A_VERIFIER','EN_EXAMEN','VERIFIE','REFUSE','SUSPENDU')),
  created_at timestamptz not null default now()
);

create table public.expenses (
  id uuid primary key default gen_random_uuid(),
  category text not null check (category in ('DEVELOPPEMENT','HEBERGEMENT','MARKETING','SALAIRES','MISSIONS','COMMUNICATIONS','MAINTENANCE','ADMINISTRATION','AUTRES')),
  description text not null,
  amount_fcfa bigint not null check (amount_fcfa > 0),
  expense_date date not null default current_date,
  recorded_by uuid not null references auth.users(id),
  created_at timestamptz not null default now()
);

create table public.pdg_centers (
  center_number integer primary key check (center_number between 1 and 18),
  center_code text not null unique,
  center_name text not null,
  configuration jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now()
);

create table public.audit_logs (
  id bigint generated always as identity primary key,
  actor_user_id uuid references auth.users(id) on delete set null,
  action_code text not null,
  target_table text not null,
  target_id text,
  before_data jsonb,
  after_data jsonb,
  ip_address inet,
  created_at timestamptz not null default now()
);

create index listings_public_search_idx on public.listings (moderation_status, availability_status, city, property_type, transaction_type);
create index listings_advertiser_idx on public.listings (advertiser_user_id, created_at desc);
create index listings_agency_idx on public.listings (agency_id, created_at desc);
create index listing_photos_listing_idx on public.listing_photos (listing_id, display_order);
create index contact_requests_client_idx on public.contact_requests (client_user_id, created_at desc);
create index contact_requests_advertiser_idx on public.contact_requests (advertiser_user_id, created_at desc);
create index appointments_participants_idx on public.appointments (client_user_id, advertiser_user_id, scheduled_at);
create index messages_conversation_idx on public.messages (conversation_id, created_at);
create index agency_members_user_idx on public.agency_members (user_id, is_active);
create index agency_invitations_expiry_idx on public.agency_invitations (expires_at) where revoked_at is null;
create index payments_payer_idx on public.payment_transactions (payer_user_id, created_at desc);
create index missions_assignee_idx on public.internal_missions (assigned_to, mission_status);
create index notifications_user_idx on public.notifications (user_id, created_at desc);
create index audit_logs_created_idx on public.audit_logs (created_at desc);

-- Defense in depth: no direct client access until dedicated RLS policies are implemented and tested.
do $$
declare t record;
begin
  for t in
    select tablename from pg_tables where schemaname = 'public'
  loop
    execute format('alter table public.%I enable row level security', t.tablename);
    execute format('revoke all on table public.%I from anon, authenticated', t.tablename);
    execute format('grant all on table public.%I to service_role', t.tablename);
  end loop;
end $$;

revoke all on all sequences in schema public from anon, authenticated;
grant usage, select on all sequences in schema public to service_role;
