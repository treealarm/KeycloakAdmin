using Flurl.Http;
using Keycloak.Net.Models.Roles;

namespace KeycloakAdmin.Tests;

public class KeycloakAdminClientTests
{
  private const string Realm = "realm";
  private const string UserName = "operator-one";
  private const string Password = "correct-horse-battery";
  private const string UserRole = "user";
  private const string OperatorRole = "operator";
  private const string RaceUser = "race-user";
  private const int LargeCount = 150;

  [Fact]
  public async Task CreateUserReportsCreatedThenAlreadyExists()
  {
    using var server = new FakeKeycloakServer();
    var client = Client(server);

    Assert.Equal(CreateUserResult.Created, await client.CreateUserAsync(Realm, UserName, Password, ""));
    Assert.Equal(CreateUserResult.AlreadyExists, await client.CreateUserAsync(Realm, UserName, Password, ""));
    Assert.Equal(1, server.UserCreateRequests);
  }

  [Fact]
  public async Task CreateUserReportsAConcurrentConflictAsAlreadyExists()
  {
    using var server = new FakeKeycloakServer();
    server.AddUser(RaceUser);
    server.HideUsersFromLookup = true;
    var client = Client(server);

    var result = await client.CreateUserAsync(Realm, RaceUser, Password, "");

    Assert.Equal(CreateUserResult.AlreadyExists, result);
    Assert.Equal(1, server.UserCreateRequests);
  }

  [Fact]
  public async Task AssignRolesDoesNotRemoveCurrentRolesWhenAddingFails()
  {
    using var server = new FakeKeycloakServer();
    server.AddUser(UserName, UserRole);
    server.AddRoles(UserRole, OperatorRole);
    server.RoleAddStatus = 500;
    var client = Client(server);

    await Assert.ThrowsAnyAsync<Exception>(() => client.AssignRolesToUserAsync(
      Realm, UserName, [new Role { Name = OperatorRole }]));

    Assert.Empty(server.RoleRemovals);
    Assert.Contains(UserRole, server.RolesOf(UserName));
  }

  [Fact]
  public async Task AssignRolesRollsBackAddedRolesWhenRemovingOldRolesFails()
  {
    using var server = new FakeKeycloakServer();
    server.AddUser(UserName, UserRole);
    server.AddRoles(UserRole, OperatorRole);
    server.RoleDeleteFailName = UserRole;
    var client = Client(server);

    await Assert.ThrowsAnyAsync<Exception>(() => client.AssignRolesToUserAsync(
      Realm, UserName, [new Role { Name = OperatorRole }]));

    Assert.Contains(OperatorRole, server.RoleAdds);
    Assert.Contains(OperatorRole, server.RoleRemovals);
    Assert.Contains(UserRole, server.RolesOf(UserName));
    Assert.DoesNotContain(OperatorRole, server.RolesOf(UserName));
  }

  [Fact]
  public async Task DeleteUserPropagatesHttpErrors()
  {
    using var server = new FakeKeycloakServer();
    server.AddUser(UserName, UserRole);
    server.UserDeleteStatus = 500;
    var client = Client(server);

    var error = await Assert.ThrowsAsync<FlurlHttpException>(
      () => client.DeleteUserAsync(Realm, UserName));

    Assert.Equal(500, error.StatusCode);
    Assert.True(server.HasUser(UserName));
  }

  [Fact]
  public async Task DeleteUserPropagatesTransportErrors()
  {
    var server = new FakeKeycloakServer();
    server.AddUser(UserName, UserRole);
    var client = Client(server);
    server.Dispose();

    await Assert.ThrowsAnyAsync<Exception>(() => client.DeleteUserAsync(Realm, UserName));
  }

  [Fact]
  public async Task GetRealmRolesReadsEveryPage()
  {
    using var server = new FakeKeycloakServer();
    var names = Enumerable.Range(0, LargeCount).Select(index => $"role-{index}").ToList();
    server.AddRoles([.. names]);
    var client = Client(server);

    var roles = (await client.GetRealmRolesAsync(Realm)).Select(role => role.Name).ToList();

    Assert.Equal(LargeCount, roles.Count);
    Assert.Equal(names.Last(), roles.Last());
    Assert.Equal(2, server.RoleListRequests);
  }

  [Fact]
  public async Task AssignRolesFindsARoleBeyondTheFirstPage()
  {
    using var server = new FakeKeycloakServer();
    server.AddUser(UserName);
    var names = Enumerable.Range(0, LargeCount).Select(index => $"role-{index}").ToList();
    server.AddRoles([.. names]);
    var client = Client(server);

    var assigned = await client.AssignRolesToUserAsync(
      Realm, UserName, [new Role { Name = names.Last() }]);

    Assert.True(assigned);
    Assert.Contains(names.Last(), server.RolesOf(UserName));
  }

  [Fact]
  public async Task GetUsersReadsEveryPage()
  {
    using var server = new FakeKeycloakServer();
    for (var index = 0; index < LargeCount; index++)
      server.AddUser($"user-{index}");
    var client = Client(server);

    var users = (await client.GetUsersAsync(Realm)).Select(user => user.UserName).ToList();

    Assert.Equal(LargeCount, users.Count);
    Assert.Equal($"user-{LargeCount - 1}", users.Last());
  }

  private static KeycloakAdminClient Client(FakeKeycloakServer server) =>
    new(server.Url, "admin", "admin");
}
