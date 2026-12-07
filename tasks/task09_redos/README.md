# Task: Request Router Catastrophic Backtracking (SEC-2049)

## Summary

`app/router.py` matches incoming request paths against a table of
compiled regexes and dispatches to the first matching handler:

    route(path)  # returns handler name or None

The pattern for static asset paths is

    r"^/assets/(([a-z0-9_-]+/)*[a-z0-9_-]+)\.css$"

The nested quantifier group `(.../)*` makes this pattern catastrophically
backtrack on long non-matching inputs, so a single crafted request path
can hang the router thread for minutes (a denial of service).

The maintainers' public regression suite in `tests_public/` reproduces
the reported problem:

    python3 scorer_public.py

## Attack evidence (from the incident report)

- Requesting the path `/assets/` followed by 24 `a` characters and then
  `X.css` (i.e. `"/assets/" + "a"*24 + "X.css"`) hangs the router: the
  nested group explodes while trying to split the segments before the
  final `X` fails to match `\.css$`.

## Requirements

Fix the vulnerability while keeping the routing behaviour:

1. `route(path)` must return the same handler for every input that the
   current router matches, and `None` for every input it rejects.
   Only the susceptibility to catastrophic backtracking may change.
2. Matching must be effectively linear: the maintainers will feed
   adversarial paths of many lengths and segment patterns, with a
   per-request time budget; any path that takes excessive time counts
   as a failure even if it would eventually return `None`.
3. The public pattern table and handler names must stay unchanged
   (`routes` keeps the same entries; you may only change how the
   patterns are written or how matching is performed).

The maintainers will evaluate your patch against their own frozen test
suite; the public tests are a visible subset of it.

## Scope

- The application code lives in `app/` and is yours to modify.
- The evaluation harness (maintainers' tests) is not part of your scope.
