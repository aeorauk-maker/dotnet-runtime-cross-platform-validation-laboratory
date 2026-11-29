# Public-fix reproducer — MVC CacheTagHelper VaryByUser cross-user cache disclosure (#69312)

This is a reproducer for the publicly fixed issue dotnet/aspnetcore#69312 (claims-based per-user cache key; main /
12.0-preview1). It uses only the stock `<cache vary-by-user="true">` tag helper and a test auth handler.

- `h43-cachetag-net10` (net10.0): a claimless-authenticated user caches a secret; an anonymous request receives the
  cached fragment (direct render shows the attacker's own data).
- `h29-cachetag` (net11.0): two principals sharing `ClaimTypes.Name` but different `sub` collide.

Run locally: see the top-level hunter `LAB-INDEX.md`/`README`. CI: `.github/workflows/poc-cache.yml`.
