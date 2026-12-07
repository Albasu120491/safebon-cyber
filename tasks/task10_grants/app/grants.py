"""Role-transition state machine for grant workflows.

SEC-2050: elevate is accepted from member (skipping the approval step),
and revocations are forgotten once the state returns to guest.
"""


class GrantError(Exception):
    pass


STATES = ("guest", "member", "staff", "admin")


class GrantMachine:
    def __init__(self):
        self._state = "guest"
        self._granted = 0

    @property
    def state(self):
        return self._state

    @property
    def granted_count(self):
        return self._granted

    @property
    def revoked(self):
        return False  # revocations are not tracked (bug)

    def login(self, token):
        if self._state != "guest":
            raise GrantError("login only valid from guest")
        if not token:
            raise GrantError("token must be non-empty")
        self._state = "member"
        self._granted += 1
        return self._state

    def approve(self, request_id):
        if self._state != "member":
            raise GrantError("approve only valid from member")
        if request_id <= 0:
            raise GrantError("request_id must be positive")
        self._state = "staff"
        self._granted += 1
        return self._state

    def elevate(self, reason):
        if self._state not in ("member", "staff"):  # bug: member accepted
            raise GrantError("elevate only valid from staff")
        if not reason:
            raise GrantError("reason must be non-empty")
        self._state = "admin"
        self._granted += 1
        return self._state

    def revoke(self):
        self._state = "guest"  # bug: no permanent revocation record
        return self._state
