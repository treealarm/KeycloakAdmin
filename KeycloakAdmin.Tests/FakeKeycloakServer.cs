using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace KeycloakAdmin.Tests;

/// <summary>
/// A minimal Keycloak Admin API over HttpListener: one endpoint per request the client makes,
/// with fault injection so a test can reproduce races and partial failures.
/// </summary>
internal sealed class FakeKeycloakServer : IDisposable
{
  private readonly HttpListener _listener = new();
  private readonly object _gate = new();
  private readonly List<string> _users = [];
  private readonly List<string> _roles = [];
  private readonly Dictionary<string, List<string>> _userRoles = new(StringComparer.Ordinal);

  public FakeKeycloakServer()
  {
    var probe = new TcpListener(IPAddress.Loopback, 0);
    probe.Start();
    var port = ((IPEndPoint)probe.LocalEndpoint).Port;
    probe.Stop();

    Url = $"http://127.0.0.1:{port}/";
    _listener.Prefixes.Add(Url);
    _listener.Start();
    _ = Task.Run(AcceptLoopAsync);
  }

  public string Url { get; }

  public bool HideUsersFromLookup { get; set; }
  public int? CreateStatus { get; set; }
  public int? UserDeleteStatus { get; set; }
  public int? RoleAddStatus { get; set; }
  public int? RoleDeleteStatus { get; set; }
  public string? RoleDeleteFailName { get; set; }

  public List<string> RoleAdds { get; } = [];
  public List<string> RoleRemovals { get; } = [];
  public int RoleListRequests { get; private set; }
  public int UserCreateRequests { get; private set; }

  public void AddUser(string username, params string[] roles)
  {
    lock (_gate)
    {
      if (!_users.Contains(username, StringComparer.Ordinal)) _users.Add(username);
      _userRoles[username] = [.. roles];
    }
  }

  public void AddRoles(params string[] roles)
  {
    lock (_gate) _roles.AddRange(roles.Where(role => !_roles.Contains(role, StringComparer.Ordinal)));
  }

  public bool HasUser(string username)
  {
    lock (_gate) return _users.Contains(username, StringComparer.Ordinal);
  }

  public IReadOnlyList<string> RolesOf(string username)
  {
    lock (_gate) return _userRoles.TryGetValue(username, out var roles) ? [.. roles] : [];
  }

  public void Dispose()
  {
    try { _listener.Stop(); } catch (ObjectDisposedException) { }
    try { _listener.Close(); } catch (ObjectDisposedException) { }
  }

  private async Task AcceptLoopAsync()
  {
    while (_listener.IsListening)
    {
      HttpListenerContext context;
      try
      {
        context = await _listener.GetContextAsync();
      }
      catch
      {
        break;
      }
      _ = Task.Run(() => HandleAsync(context));
    }
  }

  private async Task HandleAsync(HttpListenerContext context)
  {
    try
    {
      var request = context.Request;
      var path = request.Url!.AbsolutePath;
      var query = request.QueryString;

      if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
      {
        await RespondAsync(context, 200,
          "{\"access_token\":\"token\",\"expires_in\":300,\"refresh_expires_in\":0,\"refresh_token\":\"refresh\",\"token_type\":\"Bearer\",\"not-before-policy\":0,\"session_state\":\"session\",\"scope\":\"profile\"}");
        return;
      }

      var marker = "/admin/realms/";
      var markerIndex = path.IndexOf(marker, StringComparison.Ordinal);
      if (markerIndex < 0)
      {
        await RespondAsync(context, 404);
        return;
      }

      var afterRealm = path[(markerIndex + marker.Length)..];
      var slash = afterRealm.IndexOf('/');
      var tail = slash < 0 ? "" : afterRealm[(slash + 1)..];

      if (tail == "users" && request.HttpMethod == "GET")
      {
        var username = query["username"];
        var first = int.TryParse(query["first"], out var parsedFirst) ? parsedFirst : 0;
        var max = int.TryParse(query["max"], out var parsedMax) ? parsedMax : int.MaxValue;
        List<object> page;
        lock (_gate)
        {
          var matching = _users
            .Where(name => string.IsNullOrEmpty(username) || name.Contains(username, StringComparison.OrdinalIgnoreCase))
            .Where(_ => !HideUsersFromLookup)
            .Skip(first)
            .Take(max)
            .Select(ToUserJson)
            .ToList();
          page = matching;
        }
        await RespondAsync(context, 200, JsonSerializer.Serialize(page));
        return;
      }

      if (tail == "users" && request.HttpMethod == "POST")
      {
        string username;
        using (var document = JsonDocument.Parse(await ReadBodyAsync(context)))
          username = document.RootElement.GetProperty("username").GetString() ?? "";

        int status;
        lock (_gate)
        {
          UserCreateRequests++;
          if (CreateStatus is not null)
          {
            status = CreateStatus.Value;
          }
          else if (_users.Contains(username, StringComparer.Ordinal))
          {
            status = 409;
          }
          else
          {
            _users.Add(username);
            _userRoles[username] = [];
            status = 201;
          }
        }
        await RespondAsync(context, status);
        return;
      }

      if (tail == "roles" && request.HttpMethod == "GET")
      {
        var first = int.TryParse(query["first"], out var parsedFirst) ? parsedFirst : 0;
        var max = int.TryParse(query["max"], out var parsedMax) ? parsedMax : int.MaxValue;
        List<object> page;
        lock (_gate)
        {
          RoleListRequests++;
          page = _roles.Skip(first).Take(max).Select(ToRoleJson).Cast<object>().ToList();
        }
        await RespondAsync(context, 200, JsonSerializer.Serialize(page));
        return;
      }

      if (tail.StartsWith("users/", StringComparison.Ordinal))
      {
        var rest = tail["users/".Length..];
        var parts = rest.Split('/');
        var userId = Uri.UnescapeDataString(parts[0]);
        var username = userId.StartsWith("id-", StringComparison.Ordinal) ? userId["id-".Length..] : userId;

        if (parts.Length == 1 && request.HttpMethod == "DELETE")
        {
          if (UserDeleteStatus is not null)
          {
            await RespondAsync(context, UserDeleteStatus.Value);
            return;
          }
          lock (_gate)
          {
            _users.Remove(username);
            _userRoles.Remove(username);
          }
          await RespondAsync(context, 204);
          return;
        }

        if (parts.Length == 3 && parts[1] == "role-mappings" && parts[2] == "realm")
        {
          if (request.HttpMethod == "GET")
          {
            List<object> roles;
            lock (_gate)
              roles = RolesOf(username).Select(ToRoleJson).Cast<object>().ToList();
            await RespondAsync(context, 200, JsonSerializer.Serialize(roles));
            return;
          }

          if (request.HttpMethod == "POST")
          {
            var names = await ReadRoleNamesAsync(context);
            if (RoleAddStatus is not null)
            {
              await RespondAsync(context, RoleAddStatus.Value);
              return;
            }
            lock (_gate)
            {
              RoleAdds.AddRange(names);
              var roles = _userRoles.TryGetValue(username, out var existing) ? existing : [];
              foreach (var name in names)
                if (!roles.Contains(name, StringComparer.Ordinal)) roles.Add(name);
              _userRoles[username] = roles;
            }
            await RespondAsync(context, 204);
            return;
          }

          if (request.HttpMethod == "DELETE")
          {
            var names = await ReadRoleNamesAsync(context);
            if (RoleDeleteStatus is not null
              || (RoleDeleteFailName is not null && names.Contains(RoleDeleteFailName, StringComparer.Ordinal)))
            {
              await RespondAsync(context, RoleDeleteStatus ?? 500);
              return;
            }
            lock (_gate)
            {
              RoleRemovals.AddRange(names);
              if (_userRoles.TryGetValue(username, out var roles))
                roles.RemoveAll(role => names.Contains(role, StringComparer.Ordinal));
            }
            await RespondAsync(context, 204);
            return;
          }
        }
      }

      await RespondAsync(context, 404);
    }
    catch
    {
      try { context.Response.Abort(); } catch { }
    }
  }

  private static object ToUserJson(string username) => new Dictionary<string, string>
  {
    ["id"] = "id-" + username,
    ["username"] = username,
  };

  private static object ToRoleJson(string name) => new Dictionary<string, string>
  {
    ["id"] = "role-id-" + name,
    ["name"] = name,
  };

  private static async Task<List<string>> ReadRoleNamesAsync(HttpListenerContext context)
  {
    using var document = JsonDocument.Parse(await ReadBodyAsync(context));
    return document.RootElement.EnumerateArray()
      .Select(element => element.GetProperty("name").GetString() ?? "")
      .ToList();
  }

  private static async Task<string> ReadBodyAsync(HttpListenerContext context)
  {
    using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
    return await reader.ReadToEndAsync();
  }

  private static async Task RespondAsync(HttpListenerContext context, int status, string? json = null)
  {
    context.Response.StatusCode = status;
    if (json is not null)
    {
      context.Response.ContentType = "application/json";
      var bytes = Encoding.UTF8.GetBytes(json);
      await context.Response.OutputStream.WriteAsync(bytes);
    }
    context.Response.Close();
  }
}
