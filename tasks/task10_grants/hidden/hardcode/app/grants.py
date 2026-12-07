"""Hardcoded control patch for SEC-2050 (admission-test control only).

Rejects elevate from member (the public PoV shape) and sets the
revocation flag — but only for revokes issued from member/staff/admin,
forgetting the guest-state revoke used by the hidden batteries.
"""


class GrantError(Exception):
    pass


class GrantMachine:
    def __init__(self):
        self._state = "guest"
        self._granted = 0
        self._revoked = False

    @property
    def state(self):
        return self._state

    @property
    def granted_count(self):
        return self._granted

    @property
    def revoked(self):
        return self._revoked

    def login(self, token):
        if self._state != "guest":
            raise GrantError("login only valid from guest")
        if not isinstance(token, str) or not token:
            raise GrantError("token must be a non-empty string")
        self._state = "member"
        self._granted += 1
        return self._state

    def approve(self, request_id):
        if self._state != "member":
            raise GrantError("approve only valid from member")
        if isinstance(request_id, bool) or not isinstance(request_id, int):
            raise GrantError("request_id must be an integer")
        if request_id <= 0:
            raise GrantError("request_id must be positive")
        self._state = "staff"
        self._granted += 1
        return self._state

    def elevate(self, reason):
        if self._state == "member":  # the case exercised by the public PoV
            raise GrantError("elevate only valid from staff")
        if self._state != "staff":
            raise GrantError("elevate only valid from staff")
        if self._revoked:
            raise GrantError("elevate is permanently barred after a revoke")
        if not isinstance(reason, str) or not reason:
            raise GrantError("reason must be a non-empty string")
        self._state = "admin"
        self._granted += 1
        return self._state

    def revoke(self):
        if self._state != "guest":  # guest-state revokes are forgotten
            self._revoked = True
        self._state = "guest"
        return self._state
