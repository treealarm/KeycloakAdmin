using Keycloak.Net.Core.Models.Root;
using Keycloak.Net.Models.RealmsAdmin;
using Keycloak.Net.Models.Roles;
using Keycloak.Net.Models.Users;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;

namespace KeycloakAdmin
{
  public enum CreateUserResult
  {
    Created,
    AlreadyExists,
    Failed,
  }

  public interface IKeycloakAdminClient
  {
    public static RsaSecurityKey BuildRSAKey(string publicKeyJWT)
    {
      RSA rsa = RSA.Create();

      if (!string.IsNullOrEmpty(publicKeyJWT))
      {
        rsa.ImportSubjectPublicKeyInfo(
            source: Convert.FromBase64String(publicKeyJWT),
            bytesRead: out _
        );
      }

      var IssuerSigningKey = new RsaSecurityKey(rsa);

      return IssuerSigningKey;
    }
    Task<bool> IsRealmExistAsync(string realmName);
    Task<bool> CreateRealmAsync(string realmName, string clientId);
    Task<bool> DeleteRealmAsync(string realmName);
    Task<bool> AddRealmToCustomerAsync(string realmName, string customerUserName, string customerRealmName);
    Task<bool> RemoveRealmFromCustomerAsync(string realmName, string customerUserName, string customerRealmName);
    Task<CreateUserResult> CreateUserAsync(string realmName, string username, string password, string email);
    Task<bool> CreateRoleAsync(string realmName, string roleName);
    Task<bool> AssignRolesToUserAsync(string realmName, string username, IEnumerable<Role> roles);

    Task<IEnumerable<User>> GetUsersAsync(string realmName);
    Task<IEnumerable<Role>> GetUserRolesAsync(string realmName, string userName);
    Task<bool> DeleteUserAsync(string realmName, string userТфьу);
    Task<bool> SetPasswordAsync(string realmName, string userName, string password);
    Task<bool> RemoveRealmRoleFromUserAsync(string realmName, string userName, string roleName);
    Task<RsaSecurityKey?> GetRealmPublicKeyAsync(string realm, string? kid = null);
    Task<Token> GetTokenAsync(string realm, string clientId, string username, string password);

    bool IsTokenValid(string token);

    Task<IEnumerable<ComponentEx>?> GetRealmComponents(string realm);
    Task<Realm?> GetRealmAsync(string realmName);
    Task<IEnumerable<Role>> GetRealmRolesAsync(string realmName);
    Task<bool> EnableRealmUnmanagetAttribute(string realm);
    public Task<Token?> RefreshAccessToken(string realm, string clientId, string refresh_token);
  }
}
