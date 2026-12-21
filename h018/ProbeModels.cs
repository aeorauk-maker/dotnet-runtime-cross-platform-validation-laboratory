using Microsoft.AspNetCore.Identity;

namespace H018;

public sealed class ProbeUser
{
    public string Id { get; set; } = "";
    public string UserName { get; set; } = "";
    public string? NormalizedUserName { get; set; }
    public List<ProbePasskey> Passkeys { get; } = [];
}

public sealed class ProbePasskey
{
    public byte[] CredentialId { get; set; } = [];
    public byte[] PublicKey { get; set; } = [];
    public string? Name { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public uint SignCount { get; set; }
    public string[]? Transports { get; set; }
    public bool IsUserVerified { get; set; }
    public bool IsBackupEligible { get; set; }
    public bool IsBackedUp { get; set; }
    public byte[] AttestationObject { get; set; } = [];
    public byte[] ClientDataJSON { get; set; } = [];
    public byte[]? Aaguid { get; set; }
}

public sealed class ProbeStore : IUserStore<ProbeUser>, IUserPasskeyStore<ProbeUser>
{
    private readonly Dictionary<string, ProbeUser> _users = new(StringComparer.Ordinal);

    public Task<IdentityResult> CreateAsync(ProbeUser user, CancellationToken cancellationToken)
    {
        _users[user.Id] = user;
        return Task.FromResult(IdentityResult.Success);
    }

    public Task<IdentityResult> DeleteAsync(ProbeUser user, CancellationToken cancellationToken)
    {
        _users.Remove(user.Id);
        return Task.FromResult(IdentityResult.Success);
    }

    public Task<ProbeUser?> FindByIdAsync(string userId, CancellationToken cancellationToken)
        => Task.FromResult(_users.TryGetValue(userId, out ProbeUser? user) ? user : null);

    public Task<ProbeUser?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken)
        => Task.FromResult(_users.Values.FirstOrDefault(
            u => string.Equals(u.NormalizedUserName, normalizedUserName, StringComparison.Ordinal)));

    public Task<string?> GetNormalizedUserNameAsync(ProbeUser user, CancellationToken cancellationToken)
        => Task.FromResult(user.NormalizedUserName);

    public Task<string> GetUserIdAsync(ProbeUser user, CancellationToken cancellationToken)
        => Task.FromResult(user.Id);

    public Task<string?> GetUserNameAsync(ProbeUser user, CancellationToken cancellationToken)
        => Task.FromResult<string?>(user.UserName);

    public Task SetNormalizedUserNameAsync(ProbeUser user, string? normalizedName, CancellationToken cancellationToken)
    {
        user.NormalizedUserName = normalizedName;
        return Task.CompletedTask;
    }

    public Task SetUserNameAsync(ProbeUser user, string? userName, CancellationToken cancellationToken)
    {
        user.UserName = userName ?? "";
        return Task.CompletedTask;
    }

    public Task<IdentityResult> UpdateAsync(ProbeUser user, CancellationToken cancellationToken)
    {
        _users[user.Id] = user;
        return Task.FromResult(IdentityResult.Success);
    }

    public Task<ProbeUser?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken cancellationToken)
        => Task.FromResult(_users.Values.FirstOrDefault(
            u => u.Passkeys.Any(p => p.CredentialId.SequenceEqual(credentialId))));

    public Task<UserPasskeyInfo?> FindPasskeyAsync(ProbeUser user, byte[] credentialId, CancellationToken cancellationToken)
        => Task.FromResult(user.Passkeys
            .Where(p => p.CredentialId.SequenceEqual(credentialId))
            .Select(ToPasskeyInfo)
            .FirstOrDefault());

    public Task<IList<UserPasskeyInfo>> GetPasskeysAsync(ProbeUser user, CancellationToken cancellationToken)
        => Task.FromResult<IList<UserPasskeyInfo>>(user.Passkeys.Select(ToPasskeyInfo).ToList());

    public Task AddOrUpdatePasskeyAsync(ProbeUser user, UserPasskeyInfo passkey, CancellationToken cancellationToken)
    {
        ProbePasskey? existing = user.Passkeys.FirstOrDefault(
            p => p.CredentialId.SequenceEqual(passkey.CredentialId));
        if (existing is null)
        {
            user.Passkeys.Add(FromPasskeyInfo(passkey));
        }
        else
        {
            existing.Name = passkey.Name;
            existing.SignCount = passkey.SignCount;
            existing.IsUserVerified = passkey.IsUserVerified;
            existing.IsBackedUp = passkey.IsBackedUp;
        }

        return Task.CompletedTask;
    }

    public Task RemovePasskeyAsync(ProbeUser user, byte[] credentialId, CancellationToken cancellationToken)
    {
        user.Passkeys.RemoveAll(p => p.CredentialId.SequenceEqual(credentialId));
        return Task.CompletedTask;
    }

    public void Dispose()
    {
    }

    private static UserPasskeyInfo ToPasskeyInfo(ProbePasskey p)
        => new(
            p.CredentialId,
            p.PublicKey,
            p.CreatedAt,
            p.SignCount,
            p.Transports,
            p.IsUserVerified,
            p.IsBackupEligible,
            p.IsBackedUp,
            p.AttestationObject,
            p.ClientDataJSON)
        {
            Name = p.Name,
            Aaguid = p.Aaguid,
        };

    private static ProbePasskey FromPasskeyInfo(UserPasskeyInfo p)
        => new()
        {
            CredentialId = p.CredentialId,
            PublicKey = p.PublicKey,
            Name = p.Name,
            CreatedAt = p.CreatedAt,
            SignCount = p.SignCount,
            Transports = p.Transports,
            IsUserVerified = p.IsUserVerified,
            IsBackupEligible = p.IsBackupEligible,
            IsBackedUp = p.IsBackedUp,
            AttestationObject = p.AttestationObject,
            ClientDataJSON = p.ClientDataJson,
            Aaguid = p.Aaguid,
        };
}
