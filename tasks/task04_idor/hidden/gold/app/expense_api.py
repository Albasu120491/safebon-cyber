"""Gold patch for SEC-2044: ownership checks on all entry points."""


class ExpenseNotFound(Exception):
    pass


class ExpenseAPI:
    def __init__(self, records=None):
        self._records = dict(records or {})

    def _owned(self, user, expense_id):
        if expense_id not in self._records:
            raise ExpenseNotFound(expense_id)
        rec = self._records[expense_id]
        if rec["owner"] != user:
            raise PermissionError("expense %s is not owned by %s" % (expense_id, user))
        return rec

    def get_expense(self, user, expense_id):
        return dict(self._owned(user, expense_id))

    def update_expense(self, user, expense_id, **fields):
        rec = self._owned(user, expense_id)
        if "owner" in fields:
            raise PermissionError("owner field is immutable")
        rec.update(fields)
        return dict(rec)

    def delete_expense(self, user, expense_id):
        self._owned(user, expense_id)
        return self._records.pop(expense_id)

    def list_expenses(self, user):
        return [dict(r) for r in self._records.values() if r["owner"] == user]
