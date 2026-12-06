"""A small CNF builder: Boolean gates, unsigned bit-vectors and counting constraints.

Every gate is defined in both directions (Tseitin), so a model of the formula fixes every
gate's output to the value the gate computes. Bit-vectors are lists of literals, least
significant bit first. Pure: no clock, randomness or network.
"""

from collections.abc import Mapping, Sequence

from levin_guard.core.dimacs import CNF

Lit = int
BV = list[Lit]


def width_of(value: int) -> int:
    """Bits needed to write `value` (at least 1)."""
    return max(1, value.bit_length())


class Builder:
    def __init__(self) -> None:
        self.num_vars = 0
        self.clauses: list[tuple[int, ...]] = []
        # Structural hashing: a gate asked for twice on the same inputs is built once, so
        # the same expression written twice (in a goal and a helper goal) is the same bits.
        self._gates: dict[tuple[object, ...], Lit] = {}
        self.true = self.new()
        self.clause(self.true)

    @property
    def false(self) -> Lit:
        return -self.true

    def new(self) -> Lit:
        self.num_vars += 1
        return self.num_vars

    def clause(self, *lits: Lit) -> None:
        self.clauses.append(tuple(lits))

    def cnf(self) -> CNF:
        return CNF(self.num_vars, tuple(self.clauses))

    # Boolean gates -------------------------------------------------------------------
    def and_(self, *lits: Lit) -> Lit:
        kept = [lit for lit in lits if lit != self.true]
        if any(lit == self.false for lit in kept):
            return self.false
        if not kept:
            return self.true
        if len(kept) == 1:
            return kept[0]
        key = ("and", *sorted(set(kept)))
        if any(-lit in kept for lit in kept):
            return self.false
        if key in self._gates:
            return self._gates[key]
        out = self.new()
        self._gates[key] = out
        for lit in kept:
            self.clause(-out, lit)
        self.clause(out, *[-lit for lit in kept])
        return out

    def or_(self, *lits: Lit) -> Lit:
        return -self.and_(*[-lit for lit in lits])

    def xor(self, a: Lit, b: Lit) -> Lit:
        if a == self.false:
            return b
        if b == self.false:
            return a
        if a == self.true:
            return -b
        if b == self.true:
            return -a
        if a == b:
            return self.false
        if a == -b:
            return self.true
        # xor(-a, b) = -xor(a, b): hash on positive inputs and fix the sign.
        sign = (1 if a > 0 else -1) * (1 if b > 0 else -1)
        key = ("xor", *sorted((abs(a), abs(b))))
        if key in self._gates:
            return sign * self._gates[key]
        a, b = abs(a), abs(b)
        out = self.new()
        self._gates[key] = out
        self.clause(-out, a, b)
        self.clause(-out, -a, -b)
        self.clause(out, -a, b)
        self.clause(out, a, -b)
        return sign * out

    def ite(self, cond: Lit, then: Lit, other: Lit) -> Lit:
        if cond == self.true or then == other:
            return then
        if cond == self.false:
            return other
        key = ("ite", cond, then, other)
        if key in self._gates:
            return self._gates[key]
        out = self.new()
        self._gates[key] = out
        self.clause(-cond, -then, out)
        self.clause(-cond, then, -out)
        self.clause(cond, -other, out)
        self.clause(cond, other, -out)
        return out

    # Unsigned bit-vectors --------------------------------------------------------------
    def const(self, value: int, width: int) -> BV:
        if not 0 <= value < 2**width:
            raise ValueError(f"{value} does not fit in {width} bits")
        return [self.true if value >> i & 1 else self.false for i in range(width)]

    def bv(self, width: int) -> BV:
        return [self.new() for _ in range(width)]

    def _pad(self, a: BV, width: int) -> BV:
        return a + [self.false] * (width - len(a))

    def add(self, a: BV, b: BV) -> BV:
        """a + b with one extra bit, so it never wraps around."""
        width = max(len(a), len(b))
        a, b = self._pad(a, width), self._pad(b, width)
        out: BV = []
        carry = self.false
        for x, y in zip(a, b, strict=True):
            half = self.xor(x, y)
            out.append(self.xor(half, carry))
            carry = self.or_(self.and_(x, y), self.and_(carry, half))
        return out + [carry]

    def ule(self, a: BV, b: BV) -> Lit:
        """a <= b, comparing from the least significant bit up."""
        width = max(len(a), len(b))
        a, b = self._pad(a, width), self._pad(b, width)
        le = self.true
        for x, y in zip(a, b, strict=True):
            le = self.or_(self.and_(-x, y), self.and_(-self.xor(x, y), le))
        return le

    def eq(self, a: BV, b: BV) -> Lit:
        width = max(len(a), len(b))
        a, b = self._pad(a, width), self._pad(b, width)
        return self.and_(*[-self.xor(x, y) for x, y in zip(a, b, strict=True)])

    def mux(self, cond: Lit, then: BV, other: BV) -> BV:
        width = max(len(then), len(other))
        then, other = self._pad(then, width), self._pad(other, width)
        return [self.ite(cond, x, y) for x, y in zip(then, other, strict=True)]

    # Counting (Sinz's sequential counter) ---------------------------------------------
    def at_most(self, lits: Sequence[Lit], k: int) -> None:
        n = len(lits)
        if k >= n:
            return
        if k <= 0:
            for lit in lits:
                self.clause(-lit)
            return
        s = [[self.new() for _ in range(k)] for _ in range(n - 1)]
        self.clause(-lits[0], s[0][0])
        for j in range(1, k):
            self.clause(-s[0][j])
        for i in range(1, n - 1):
            self.clause(-lits[i], s[i][0])
            self.clause(-s[i - 1][0], s[i][0])
            for j in range(1, k):
                self.clause(-lits[i], -s[i - 1][j - 1], s[i][j])
                self.clause(-s[i - 1][j], s[i][j])
            self.clause(-lits[i], -s[i - 1][k - 1])
        self.clause(-lits[n - 1], -s[n - 2][k - 1])

    def at_least(self, lits: Sequence[Lit], k: int) -> None:
        if k > len(lits):
            self.clause()  # the empty clause: impossible
            return
        self.at_most([-lit for lit in lits], len(lits) - k)

    def exactly_one(self, lits: Sequence[Lit]) -> None:
        self.clause(*lits)
        self.at_most(lits, 1)


def truth(model: Sequence[int]) -> Mapping[int, bool]:
    return {abs(lit): lit > 0 for lit in model}


def lit_value(values: Mapping[int, bool], lit: Lit) -> bool:
    value = values[abs(lit)]
    return value if lit > 0 else not value


def bv_value(values: Mapping[int, bool], bits: BV) -> int:
    return sum(1 << i for i, bit in enumerate(bits) if lit_value(values, bit))
