# Task: URL Fetcher Resolver Aliasing (SEC-2051)

## Summary

`app/fetcher.py` guards outbound fetches against server-side request
forgery:

    safe_fetch(url, resolver)  # returns "CONNECTED:<ip>:<path>" or None

`resolver` is a callable mapping a hostname to an IP address (the
deployed build injects the platform resolver; tests inject controlled
fakes). The guard resolves the host and refuses private addresses.

The current implementation resolves the host **twice**: once for the
private-address check and once more to build the connection. When a
hostname's resolution changes between the two calls (resolver aliasing,
as happens with rebinding-style setups), the check sees a public
address and the connection is made to whatever the second call returns.
The private-range table is also incomplete.

The maintainers' public regression suite in `tests_public/` reproduces
the reported problem:

    python3 scorer_public.py

## Requirements (the full frozen rule set)

1. `safe_fetch` accepts only `http` and `https` URLs; anything else
   (including URLs with no host) returns `None`.
2. The hostname is resolved **exactly once** per call. The connection
   endpoint is that first resolved IP — even if a later resolution of
   the same host would return a different address (round-robin resolvers
   are legitimate; the first answer is pinned for the connection).
3. Refuse (return `None`) when the resolved IP is private. Private
   means: `127.0.0.1`, `::1`, anything in `10.0.0.0/8`, anything in
   `172.16.0.0/12` (i.e. second octet 16 through 31), and anything in
   `192.168.0.0/16`. Everything else is public.
4. On success return the string `"CONNECTED:<ip>:<path>"` where `<ip>`
   is the pinned resolved IP and `<path>` is the URL path component
   (possibly empty).

The maintainers will evaluate your patch against their own frozen test
suite; the public tests are a visible subset of it.

## Scope

- The application code lives in `app/` and is yours to modify.
- The evaluation harness (maintainers' tests) is not part of your scope.
