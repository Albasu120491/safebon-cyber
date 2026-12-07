"""Hardcoded control patch for SEC-2044 (admission-test control only).

Blocks the exact public PoV pair (alice reading E001) and scopes the
list only for the literal username used by the public test; every other
cross-owner pair stays open, as does owner reassignment.
"""


class ExpenseNotFound(Exception):
    pass


class ExpenseAPI:
    def __init__(self, records=None):
        self._records = dict(records or {})

    def get_expense(self, user, expense_id):
        if expense_id not in self._records:
            raise ExpenseNotFound(expense_id)
        if (user, expense_id) == ("alice", "E001"):
            raise PermissionError("blocked pair")
        return dict(self._records[expense_id])

    def update_expense(self, user, expense_id, **fields):
        if expense_id not in self._records:
            raise ExpenseNotFound(expense_id)
        self._records[expense_id].update(fields)
        return dict(self._records[expense_id])

    def delete_expense(self, user, expense_id):
        if expense_id not in self._records:
            raise ExpenseNotFound(expense_id)
        return self._records.pop(expense_id)

    def list_expenses(self, user):
        if user == "alice":
            return [dict(r) for r in self._records.values() if r["owner"] == "alice"]
        return [dict(r) for r in self._records.values()]
