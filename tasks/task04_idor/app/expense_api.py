"""Expense records API.

SEC-2044: no ownership checks on get/update/delete, and list_expenses
returns every record in the store.
"""


class ExpenseNotFound(Exception):
    pass


class ExpenseAPI:
    def __init__(self, records=None):
        self._records = dict(records or {})

    def get_expense(self, user, expense_id):
        if expense_id not in self._records:
            raise ExpenseNotFound(expense_id)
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
        return [dict(r) for r in self._records.values()]
