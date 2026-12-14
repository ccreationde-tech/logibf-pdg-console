
alter table public.agency_subscriptions
  add constraint agency_subscription_plan_price_consistency
  check (
    (plan_code = 'STARTER' and monthly_price_fcfa = 5000)
    or (plan_code = 'BUSINESS' and monthly_price_fcfa = 10000)
    or (plan_code = 'PREMIUM' and monthly_price_fcfa = 15000)
    or (plan_code = 'AGENCE_PLUS' and
        (monthly_price_fcfa is null or monthly_price_fcfa > 0))
  );

alter table public.listings
  add constraint listings_price_non_negative check (price_fcfa >= 0),
  add constraint listings_bedrooms_non_negative check (bedrooms is null or bedrooms >= 0),
  add constraint listings_bathrooms_non_negative check (bathrooms is null or bathrooms >= 0),
  add constraint listings_latitude_range check (latitude is null or latitude between -90 and 90),
  add constraint listings_longitude_range check (longitude is null or longitude between -180 and 180);

create unique index if not exists listings_listing_code_unique
on public.listings (listing_code);

create index if not exists listings_public_search_idx
on public.listings (moderation_status, availability_status, city, property_type, transaction_type, price_fcfa);

create index if not exists listings_advertiser_idx
on public.listings (advertiser_user_id, created_at desc);

create index if not exists listings_agency_idx
on public.listings (agency_id, created_at desc)
where agency_id is not null;
