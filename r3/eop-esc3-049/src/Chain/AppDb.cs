using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

public class AppUser : IdentityUser
{
    public string Tenant { get; set; } = "zeta";
}

public class Tenant
{
    public string Id { get; set; } = "";
    public string Secret { get; set; } = "";
    public string OwnerApiKey { get; set; } = "";
}

public class TenantRecord
{
    public int Id { get; set; }
    public string TenantId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

public class ServiceApiKey
{
    public string Id { get; set; } = "";
    public string Key { get; set; } = "";
    public string Caller { get; set; } = "";
    public bool Revoked { get; set; }
}

public class AppDb : IdentityDbContext<AppUser>
{
    public AppDb(DbContextOptions<AppDb> options) : base(options) { }
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<TenantRecord> Records => Set<TenantRecord>();
    public DbSet<ServiceApiKey> ServiceKeys => Set<ServiceApiKey>();
}
