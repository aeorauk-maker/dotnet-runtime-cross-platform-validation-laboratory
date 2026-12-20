# Proposed documentation hardening

`UseHttpMethodOverride` is a stock middleware that intentionally rewrites a `POST` method
before routing. Host-native request restrictions such as IIS URL Authorization and IIS
Request Filtering have already evaluated the original `POST` by the time the managed
pipeline runs. If an administrator writes a verb-scoped deny for `DELETE` (or a Request
Filtering verb deny), a `POST` that the host allows can be rewritten to `DELETE` and routed
to the endpoint the host rule intended to deny.

## Proposed XML documentation remark

Add to `Microsoft.AspNetCore.Builder.HttpMethodOverrideExtensions` (both overloads):

```xml
<para>
Server-side request restrictions that run before the ASP.NET Core pipeline, such as IIS
URL Authorization and IIS Request Filtering, evaluate the original request method. A POST
request that the host allows can be rewritten to a method that a host verb-scoped rule
denies, and endpoint routing then executes the endpoint selected for the rewritten method.
If the application relies on verb-scoped host rules, authorize the effective method in the
application or prevent method override for those routes, in addition to the host rule.
</para>
```

## Scope

This is a documentation-only proposal; the middleware cannot know arbitrary host-side
authorization rules after the host has allowed the original request. No runtime change is
proposed here. The verification harness in this directory is the reproducible evidence.
