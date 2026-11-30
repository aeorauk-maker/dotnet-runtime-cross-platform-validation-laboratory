using System.Collections.Concurrent;
using Microsoft.AspNetCore.Identity;

public sealed class PocoUser
{
    public string Id { get; set; } = Guid.NewGuid().ToString();
    public string UserName { get; set; } = "";
    public string NormalizedUserName { get; set; } = "";
    public string? SecurityStamp { get; set; } = Guid.NewGuid().ToString();
}

public sealed class LabUserStore : IUserPasskeyStore<PocoUser>, IUserSecurityStampStore<PocoUser>
{
    private readonly ConcurrentDictionary<string, PocoUser> _users = new();
    private readonly ConcurrentDictionary<string, UserPasskeyInfo> _passkeys = new();

    public void Seed(PocoUser user)
    {
        user.NormalizedUserName = user.UserName.ToUpperInvariant();
        _users[user.Id] = user;
    }

    public Task<IdentityResult> CreateAsync(PocoUser user, CancellationToken ct)
    {
        user.NormalizedUserName = user.UserName.ToUpperInvariant();
        _users[user.Id] = user;
        return Task.FromResult(IdentityResult.Success);
    }
    public Task<IdentityResult> UpdateAsync(PocoUser user, CancellationToken ct) { _users[user.Id] = user; return Task.FromResult(IdentityResult.Success); }
    public Task<IdentityResult> DeleteAsync(PocoUser user, CancellationToken ct) { _users.TryRemove(user.Id, out _); return Task.FromResult(IdentityResult.Success); }
    public Task<PocoUser?> FindByIdAsync(string userId, CancellationToken ct) => Task.FromResult(_users.GetValueOrDefault(userId));
    public Task<PocoUser?> FindByNameAsync(string normalizedUserName, CancellationToken ct) =>
        Task.FromResult(_users.Values.FirstOrDefault(u => u.NormalizedUserName == normalizedUserName));
    public Task<string> GetUserIdAsync(PocoUser user, CancellationToken ct) => Task.FromResult(user.Id);
    public Task<string?> GetUserNameAsync(PocoUser user, CancellationToken ct) => Task.FromResult<string?>(user.UserName);
    public Task SetUserNameAsync(PocoUser user, string? userName, CancellationToken ct) { user.UserName = userName ?? ""; return Task.CompletedTask; }
    public Task<string?> GetNormalizedUserNameAsync(PocoUser user, CancellationToken ct) => Task.FromResult<string?>(user.NormalizedUserName);
    public Task SetNormalizedUserNameAsync(PocoUser user, string? normalizedName, CancellationToken ct) { user.NormalizedUserName = normalizedName ?? ""; return Task.CompletedTask; }
    public Task<string?> GetSecurityStampAsync(PocoUser user, CancellationToken ct) => Task.FromResult(user.SecurityStamp);
    public Task SetSecurityStampAsync(PocoUser user, string stamp, CancellationToken ct) { user.SecurityStamp = stamp; return Task.CompletedTask; }
    public void Dispose() { }

    public Task AddOrUpdatePasskeyAsync(PocoUser user, UserPasskeyInfo passkey, CancellationToken ct)
    {
        _passkeys[$"{user.Id}:{Convert.ToBase64String(passkey.CredentialId)}"] = passkey;
        return Task.CompletedTask;
    }
    public Task<IList<UserPasskeyInfo>> GetPasskeysAsync(PocoUser user, CancellationToken ct) =>
        Task.FromResult<IList<UserPasskeyInfo>>(_passkeys.Where(kv => kv.Key.StartsWith(user.Id + ":")).Select(kv => kv.Value).ToList());
    public Task<PocoUser?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken ct)
    {
        var id = Convert.ToBase64String(credentialId);
        var entry = _passkeys.Keys.FirstOrDefault(k => k.EndsWith(":" + id));
        if (entry is null) return Task.FromResult<PocoUser?>(null);
        var userId = entry[..entry.IndexOf(':')];
        return Task.FromResult(_users.GetValueOrDefault(userId));
    }
    public Task<UserPasskeyInfo?> FindPasskeyAsync(PocoUser user, byte[] credentialId, CancellationToken ct) =>
        Task.FromResult(_passkeys.GetValueOrDefault($"{user.Id}:{Convert.ToBase64String(credentialId)}"));
    public Task RemovePasskeyAsync(PocoUser user, byte[] credentialId, CancellationToken ct)
    {
        _passkeys.TryRemove($"{user.Id}:{Convert.ToBase64String(credentialId)}", out _);
        return Task.CompletedTask;
    }
}
