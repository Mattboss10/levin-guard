# Copied from Levin's engine (certus/fastlane/cubes.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Splitting a formula into pieces whose cubes cover every assignment (B2).

A cube is a partial assignment: a few literals. The pieces of F are F ∧ cube for cubes that
are the leaves of a complete binary decision tree, so every total assignment satisfies at
least one cube (`covers`). The tree is chosen by a lookahead on unit propagation
(`split`). Pure functions: no clock, randomness or network, so a split replays (B6).
"""

from collections.abc import Sequence

from levin_guard.core.dimacs import CNF

Cube = tuple[int, ...]


def covers(cubes: Sequence[Cube]) -> bool:
    """True if the cubes, read root first, are the leaves of a complete binary decision
    tree: all start with the same variable, both signs occur, and each half is again such
    a tree (one empty cube is a tree). Sound: then every total assignment satisfies at
    least one cube. Not complete: other covering sets are rejected."""
    if any(len({abs(lit) for lit in c}) != len(c) or 0 in c for c in cubes):
        return False
    return _tree(list(cubes))


def _tree(cubes: list[Cube]) -> bool:
    if len(cubes) == 1 and not cubes[0]:
        return True
    if not cubes or any(not c for c in cubes):
        return False
    var = abs(cubes[0][0])
    if any(abs(c[0]) != var for c in cubes):
        return False
    positive = [c[1:] for c in cubes if c[0] > 0]
    negative = [c[1:] for c in cubes if c[0] < 0]
    return bool(positive) and bool(negative) and _tree(positive) and _tree(negative)


def with_cube(cnf: CNF, cube: Cube) -> CNF:
    """The piece F ∧ cube: the cube's literals as unit clauses after F's clauses, so an
    LRAT proof for the piece refers to F's clauses by their own indices."""
    return CNF(cnf.num_vars, cnf.clauses + tuple((lit,) for lit in cube))


class Propagator:
    """Unit propagation over occurrence lists, for the lookahead. Not a solver."""

    def __init__(self, cnf: CNF) -> None:
        self.clauses = cnf.clauses
        self.occurs: dict[int, list[int]] = {}
        for index, clause in enumerate(cnf.clauses):
            for lit in set(clause):
                self.occurs.setdefault(lit, []).append(index)
        self.units = [c[0] for c in cnf.clauses if len(set(c)) == 1]
        self.has_empty = any(not c for c in cnf.clauses)

    def propagate(
        self, assumptions: Sequence[int], start: dict[int, bool] | None = None
    ) -> dict[int, bool] | None:
        """Assignment (variable -> value) implied by the assumptions and the unit clauses,
        or None on a conflict. With `start`, an assignment this method returned, only the
        assumptions' consequences are added to a copy of it (incremental lookahead)."""
        if self.has_empty:
            return None
        value = dict(start) if start is not None else {}
        queue = list(assumptions) + (self.units if start is None else [])
        while queue:
            lit = queue.pop()
            var, want = abs(lit), lit > 0
            if var in value:
                if value[var] != want:
                    return None
                continue
            value[var] = want
            for index in self.occurs.get(-lit, ()):
                unassigned: list[int] = []
                satisfied = False
                for other in self.clauses[index]:
                    current = value.get(abs(other))
                    if current is None:
                        if other not in unassigned:
                            unassigned.append(other)
                    elif current == (other > 0):
                        satisfied = True
                        break
                if satisfied:
                    continue
                if not unassigned:
                    return None
                if len(unassigned) == 1:
                    queue.append(unassigned[0])
        return value

    def reduced(self, before: dict[int, bool], after: dict[int, bool]) -> int:
        """Clauses that lost a literal between `before` and `after` but are not satisfied:
        march's 'new clauses' measure of how much a decision shrinks the formula."""
        touched: set[int] = set()
        for var, val in after.items():
            if var not in before:
                touched.update(self.occurs.get(-var if val else var, ()))
        count = 0
        for index in touched:
            if not any(after.get(abs(lit)) == (lit > 0) for lit in self.clauses[index]):
                count += 1
        return count


def split(cnf: CNF, depth: int, candidates: int = 24) -> list[Cube]:
    """Cubes from a lookahead decision tree with `depth` real decisions on every path (at
    most 2**depth leaves that need a solver, plus leaves unit propagation refutes).

    At each node, the `candidates` unassigned variables that occur most often are tried
    both ways under unit propagation; the variable with the largest product of reduced
    clauses wins. A literal whose propagation conflicts (a failed literal) is branched on
    at once without using up depth: its side is a leaf refuted trivially, and the other
    side carries all the work, so spending a level on it would halve nothing. A node
    whose propagation conflicts, or with nothing left to split on, is a leaf."""
    prop = Propagator(cnf)
    count: dict[int, int] = {}
    for clause in cnf.clauses:
        for lit in set(clause):
            count[abs(lit)] = count.get(abs(lit), 0) + 1
    order = sorted(count, key=lambda v: (-count[v], v))
    leaves: list[Cube] = []

    def node(cube: Cube, left: int, base: dict[int, bool] | None) -> None:
        while left > 0 and base is not None:
            best: tuple[float, int] | None = None
            failed: tuple[int, dict[int, bool] | None] | None = None
            for var in [v for v in order if v not in base][:candidates]:
                pos, neg = prop.propagate((var,), base), prop.propagate((-var,), base)
                if pos is None or neg is None:
                    failed = (var, neg) if pos is None else (-var, pos)
                    break
                score = float((prop.reduced(base, pos) + 1) * (prop.reduced(base, neg) + 1))
                if best is None or score > best[0]:
                    best = (score, var)
            if failed is not None:  # a loop, not recursion: chains can be long
                leaves.append((*cube, failed[0]))
                cube, base = (*cube, -failed[0]), failed[1]
                continue
            if best is None:
                break
            for lit in (best[1], -best[1]):
                node((*cube, lit), left - 1, prop.propagate((lit,), base))
            return
        leaves.append(cube)

    node((), depth, prop.propagate(()))
    return leaves


def refine(cnf: CNF, cube: Cube, depth: int) -> list[Cube]:
    """Split a piece that came back without a checkable answer (its proof was over the cap,
    or it timed out) into sub-pieces. Replacing a leaf of a complete decision tree with a
    complete subtree keeps the tree complete, so the cover check still holds."""
    return [cube + sub for sub in split(with_cube(cnf, cube), depth)]
