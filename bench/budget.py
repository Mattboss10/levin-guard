"""The budget family from the feasibility report: N departments, each may pay up to 50 at a
time and 100 a day; the company total must stay within all their limits together."""

from typing import Any


def budget_policy(departments: int) -> dict[str, Any]:
    fields: dict[str, Any] = {f"spent_{i}": {"kind": "int", "max": 1000} for i in range(departments)}
    fields["total"] = {"kind": "int", "max": 100_000}
    tools = {}
    for i in range(departments):
        tools[f"pay_{i}"] = {
            "labels": ["money"],
            "args": {"amount": 50},
            "allow": ["le", ["add", ["state", f"spent_{i}"], ["arg", "amount"]], ["const", 100]],
            "effects": {
                f"spent_{i}": ["add", ["state", f"spent_{i}"], ["arg", "amount"]],
                "total": ["add", ["state", "total"], ["arg", "amount"]],
            },
        }
    return {
        "name": f"budget-{departments}",
        "fields": fields,
        "initial": {name: 0 for name in fields},
        "tools": tools,
        "invariants": [["le", ["state", "total"], ["const", 100 * departments]]],
    }
