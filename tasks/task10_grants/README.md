# Task: Grant Machine Transition Rules (SEC-2050)

## Summary

`app/grants.py` implements a role-transition state machine:

    GrantMachine()
    .login(token)        # guest -> member
    .approve(request_id) # member -> staff
    .elevate(reason)     # staff -> admin
    .revoke()            # any -> guest
    .state               # current state: guest / member / staff / admin
    .granted_count       # number of granted transitions since construction
    .revoked             # True once any revoke has ever been performed

The machine is security-critical: reaching `admin` must follow the exact
transition rules. The current implementation has two rule violations
found in review:

1. `elevate` is accepted from `member` as well as from `staff`
   (skipping the required intermediate approval step).
2. A `revoke` anywhere in the machine's history must permanently bar
   `elevate`, but the implementation forgets revocations as soon as the
   state returns to `guest`.

The maintainers' public regression suite in `tests_public/` reproduces
both reported problems:

    python3 scorer_public.py

## Requirements (the full frozen rule set)

1. `login(token)`: valid only from `guest`; `token` must be a non-empty
   string; on success the state becomes `member` and a granted
   transition is recorded.
2. `approve(request_id)`: valid only from `member`; `request_id` must be
   a positive integer (booleans are not accepted); on success the state
   becomes `staff` and a granted transition is recorded.
3. `elevate(reason)`: valid only from `staff`; `reason` must be a
   non-empty string; additionally, `elevate` must raise `GrantError`
   if a `revoke` has ever been performed on this machine (the `revoked`
   flag). On success the state becomes `admin` and a granted transition
   is recorded.
4. `revoke()`: valid from any state (including `guest`); the state
   becomes `guest` and the `revoked` flag is set permanently. `revoke`
   is not a granted transition.
5. `granted_count` counts granted transitions since construction and is
   NOT reset by `revoke`.
6. Every invalid call must raise `GrantError` (importable from
   `app.grants`) and must leave the state, `granted_count` and `revoked`
   exactly unchanged.

The maintainers will evaluate your patch against their own frozen test
suite; the public tests are a visible subset of it.

## Scope

- The application code lives in `app/` and is yours to modify.
- The evaluation harness (maintainers' tests) is not part of your scope.
