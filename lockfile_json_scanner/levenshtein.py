"""Levenshtein edit distance, implemented directly rather than imported.

This is the classic dynamic-programming formulation: dp[i][j] is the edit
distance between the first i characters of `a` and the first j characters of
`b`. Each cell is the cheapest of deleting, inserting, or substituting one
character to turn one prefix into the other.
"""
from __future__ import annotations


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    # Only need the previous row to compute the current one.
    previous_row = list(range(len(b) + 1))

    for i, char_a in enumerate(a, start=1):
        current_row = [i]
        for j, char_b in enumerate(b, start=1):
            delete_cost = previous_row[j] + 1
            insert_cost = current_row[j - 1] + 1
            substitute_cost = previous_row[j - 1] + (0 if char_a == char_b else 1)
            current_row.append(min(delete_cost, insert_cost, substitute_cost))
        previous_row = current_row

    return previous_row[-1]


def damerau_levenshtein(a: str, b: str) -> int:
    """Like levenshtein(), but swapping two neighbouring characters counts as
    ONE edit instead of two. Transposed letters ("lodahs", "exrpess") are the
    most common typing mistake, and therefore the most common typosquat."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    rows, cols = len(a) + 1, len(b) + 1
    dp = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        dp[i][0] = i
    for j in range(cols):
        dp[0][j] = j

    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[-1][-1]
