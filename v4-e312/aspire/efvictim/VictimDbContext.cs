using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

public class VictimDbContext : DbContext
{
    public VictimDbContext(DbContextOptions<VictimDbContext> options) : base(options) { }
    public DbSet<Widget> Widgets => Set<Widget>();
}

public class Widget
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
}

public class VictimDbContextFactory : IDesignTimeDbContextFactory<VictimDbContext>
{
    public VictimDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<VictimDbContext>()
            .UseSqlite("Data Source=victim.db")
            .Options;
        return new VictimDbContext(options);
    }
}
