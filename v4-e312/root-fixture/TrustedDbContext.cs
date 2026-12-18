using Microsoft.EntityFrameworkCore;

public class TrustedDbContext : DbContext
{
    public TrustedDbContext(DbContextOptions<TrustedDbContext> options) : base(options) { }
    public DbSet<Widget> Widgets => Set<Widget>();
}

public class Widget
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
}
