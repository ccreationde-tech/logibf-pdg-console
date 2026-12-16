import "jsr:@supabase/functions-js/edge-runtime.d.ts";
Deno.serve(() => new Response(null, {
  status: 302,
  headers: {
    "location": "https://ccreationde-tech.github.io/logibf-pdg-console/",
    "cache-control": "no-store",
  },
}));
