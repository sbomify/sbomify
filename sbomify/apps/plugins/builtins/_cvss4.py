"""CVSS 4.0 scores, computed from the vector.

CVSS is owned by FIRST and used by permission. The method is in section 8 of the
specification: https://www.first.org/cvss/v4-0/specification-document
"""

import math
import re
from itertools import product

# The grammar of the OSV schema. The specification fixes the order as well.
_VECTOR = re.compile(
    r"CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]"
    r"(/E:[XAPU])?(/CR:[XHML])?(/IR:[XHML])?(/AR:[XHML])?"
    r"(/MAV:[XNALP])?(/MAC:[XLH])?(/MAT:[XNP])?(/MPR:[XNLH])?(/MUI:[XNPA])?"
    r"(/MVC:[XHLN])?(/MVI:[XHLN])?(/MVA:[XHLN])?(/MSC:[XHLN])?(/MSI:[XSHLN])?(/MSA:[XSHLN])?"
    r"(/S:[XNP])?(/AU:[XNY])?(/R:[XAUI])?(/V:[XDC])?(/RE:[XLMH])?(/U:(X|Clear|Green|Amber|Red))?"
)

# The values of each metric, most severe first.
_VALUES = {
    **{"AV": "NALP", "PR": "NLH", "UI": "NPA", "AC": "LH", "AT": "NP", "E": "APU"},
    **dict.fromkeys(("VC", "VI", "VA"), "HLN"),
    **dict.fromkeys(("SC", "SI", "SA"), "SHLN"),
    **dict.fromkeys(("CR", "IR", "AR"), "HML"),
}

# The two tables below are data from FIRST's calculator (cvss_lookup.js,
# max_composed.js and max_severity.js), in another notation:
# https://github.com/FIRSTdotorg/cvss-v4-calculator
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

# The score of each MacroVector. A key holds the levels EQ1 to EQ6, where 0 is the
# most severe. EQ3 at 2 with EQ6 at 0 cannot occur.
_SCORES: dict[tuple[int, ...], float] = dict(
    zip(
        (eq for eq in product(range(3), range(2), range(3), range(3), range(3), range(2)) if eq[2::3] != (2, 0)),
        map(
            float,
            """
                10 9.9 9.8 9.5 9.5 9.2 10 9.6 9.3 8.7 9.1 8.1 9.3 9 8.9 8 8.1 6.8 9.8 9.5 9.5 9.2 9 8.4 9.3 9.2 8.9
                8.1 8.1 6.5 8.8 8 7.8 7 6.9 4.8 9.2 8.2 7.2 7.9 6.9 5 6.9 5.5 2.7 9.9 9.7 9.5 9.2 9.2 8.5 9.5 9.1 9
                8.3 8.4 7.1 9.2 8.1 8.2 7.1 7.2 5.3 9.5 9.3 9.2 8.5 8.5 7.3 9.2 8.2 8 7.2 7 5.9 8.4 7 7.1 5.2 5 3
                8.6 7.5 5.2 7.1 5.2 2.9 6.3 2.9 1.7 9.8 9.5 9.4 8.7 9.1 8.1 9.4 8.9 8.6 7.4 7.7 6.4 8.7 7.5 7.4 6.3
                6.3 4.9 9.4 8.9 8.8 7.7 7.6 6.7 8.6 7.6 7.4 5.8 5.9 5 7.2 5.7 5.7 5.2 5.2 2.5 8.3 7 5.4 6.5 5.8 2.6
                5.3 2.1 1.3 9.5 9 8.8 7.6 7.6 7 9 7.7 7.5 6.2 6.1 5.3 7.7 6.6 6.8 5.9 5.2 3 8.9 7.8 7.6 6.7 6.2 5.8
                7.4 5.9 5.7 5.7 4.7 2.3 6.1 5.2 5.7 2.9 2.4 1.6 7.1 5.9 3 5.8 2.6 1.5 2.3 1.3 0.6 9.3 8.7 8.6 7.2
                7.5 5.8 8.6 7.4 7.4 6.1 5.6 3.4 7 5.4 5.2 4 4 2.2 8.5 7.5 7.4 5.5 6.2 5.1 7.2 5.7 5.5 4.1 4.6 1.9
                5.3 3.6 3.4 1.9 1.9 0.8 6.4 5.1 2 4.7 2.1 1.1 2.4 0.9 0.4 8.8 7.5 7.3 5.3 6 5 7.3 5.5 5.9 4 4.1 2
                5.4 4.3 4.5 2.2 2 1.1 7.5 5.5 5.8 4.5 4 2.1 6.1 5.1 4.8 1.8 2 0.9 4.6 1.8 1.7 0.7 0.8 0.2 5.3 2.4
                1.4 2.4 1.2 0.5 1 0.3 0.1
            """.split(),
        ),
        strict=True,
    )
)
# For each EQ (3 and 6 go together): its metrics and, per level, how many steps the
# most severe vectors of the level are down from the top, and the depth of the
# level. FIRST lists the vectors, but those of one level are all equally far down.
# The lowest level has no next one and needs no entry.
_DEPTHS: tuple[tuple[tuple[int, ...], str, dict[tuple[int, ...], tuple[int, int]]], ...] = (
    ((0,), "AV PR UI", {(0,): (0, 1), (1,): (1, 4)}),
    ((1,), "AC AT", {(0,): (0, 1)}),
    ((2, 5), "VC VI VA CR IR AR", {(0, 0): (0, 7), (0, 1): (3, 6), (1, 0): (1, 8), (1, 1): (3, 8)}),
    ((3,), "SC SI SA", {(0,): (1, 6), (1,): (3, 5)}),
    ((4,), "E", {(0,): (0, 1), (1,): (1, 1)}),
)


def cvss4_score(vector: str) -> float | None:
    """Score a CVSS 4.0 vector, its threat and environmental metrics included.

    The vector falls into one of 270 MacroVectors. The score of a MacroVector is
    that of its most severe vectors, so it is lowered by how far this vector is
    below them, as a share of the step to the next MacroVector.

    Returns:
        The score, or None when the vector is not valid.
    """
    if not _VECTOR.fullmatch(vector):
        return None
    given = dict(part.split(":") for part in vector.split("/")[1:] if not part.endswith(":X"))
    # A threat or requirement metric that is not defined counts as its worst
    # case, and a modified metric replaces the base one.
    m = {"E": "A", "CR": "H", "IR": "H", "AR": "H"} | given
    m |= {name[1:]: value for name, value in given.items() if name.startswith("M")}
    if all(m[name] == "N" for name in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    exposed = (m["AV"] == "N", m["PR"] == "N", m["UI"] == "N")
    high = [name for name in "CIA" if m[f"V{name}"] == "H"]
    subsequent = m["SC"] + m["SI"] + m["SA"]
    eq = (
        0 if all(exposed) else 1 if any(exposed) and m["AV"] != "P" else 2,
        int(m["AC"] + m["AT"] != "LN"),
        0 if {"C", "I"} <= set(high) else 1 if high else 2,
        0 if "S" in subsequent else 1 if "H" in subsequent else 2,
        _VALUES["E"].index(m["E"]),
        int(all(m[f"{name}R"] != "H" for name in high)),
    )
    score = _SCORES[eq]

    drops = []
    for positions, names, depths in _DEPTHS:
        level = tuple(eq[i] for i in positions)
        if level not in depths:
            continue
        start, depth = depths[level]
        distance = sum(_VALUES[name].index(m[name]) for name in names.split()) - start
        below = [key for i in positions if (key := (*eq[:i], eq[i] + 1, *eq[i + 1 :])) in _SCORES]
        drops.append((score - max(_SCORES[key] for key in below)) * distance / depth)
    if drops:
        score -= sum(drops) / len(drops)
    return math.floor(score * 10 + 0.5) / 10
