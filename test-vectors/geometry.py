# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Cells of layer 1 and layer 3 and the candidate set, computed from the text of the whitepaper with 50 digits.

Used by generate.py for boundaries.json. Nothing here comes from the library: UTM follows the JHS formulas of
IOGP 373-7-2, section 3.2.3.1, which geoconvert does not use, and every step works on exact decimal values of the
input, so a tie is a tie and not a rounding error.

Each result comes with `edge`, a distance in metres: no decision behind the result changes unless some length in
it is wrong by at least that much. 0 marks an exact tie. Comparisons of an input with a whole number of degrees
(strip, zone, 180th meridian, range) are exact in binary floating point too and do not count.
"""

import math
from decimal import ROUND_FLOOR, getcontext
from decimal import Decimal as D
from functools import cache

getcontext().prec = 50
# Two lengths that differ by less are equal: far above the rounding of 50 digits, far below any real difference.
EQUAL = D("1e-30")
INFINITY = D("Infinity")


def floor(v):
    return int(v.to_integral_value(ROUND_FLOOR))


def sin(x):
    term, total, k = x, x, 1
    while abs(term) > D("1e-55"):
        term *= -x * x / ((k + 1) * (k + 2))
        total += term
        k += 2
    return total


def atan(x):
    # Three halvings of the angle bring the series into its fast range.
    for _ in range(3):
        x = x / (1 + (1 + x * x).sqrt())
    term, total, k = x, x, 1
    while abs(term) > D("1e-55"):
        term *= -x * x
        k += 2
        total += term / k
    return 8 * total


PI = 4 * atan(D(1))


def cos(x):
    return sin(PI / 2 - x)


def tan(x):
    return sin(x) / cos(x)


def asin(x):
    return atan(x / (1 - x * x).sqrt())


def sinh(x):
    return (x.exp() - (-x).exp()) / 2


def cosh(x):
    return (x.exp() + (-x).exp()) / 2


def asinh(x):
    return (x + (x * x + 1).sqrt()).ln() if x >= 0 else -asinh(-x)


def atanh(x):
    return ((1 + x) / (1 - x)).ln() / 2


def rad(degrees):
    return degrees * PI / 180


def deg(radians):
    return radians * 180 / PI


R = D(6378137)
# Metres per degree of latitude on the sphere of radius R.
DEGREE = rad(R)


# UTM: IOGP 373-7-2, section 3.2.3.1 (JHS), with WGS 84. The series end at n^4, which leaves 0.2 micrometres at most.
F = 1 / D("298.257223563")
E1 = (F * (2 - F)).sqrt()
N1 = F / (2 - F)
B0 = R / (1 + N1) * (1 + N1**2 / 4 + N1**4 / 64)
K0 = D("0.9996")
H = [N1 / 2 - 2 * N1**2 / 3 + 5 * N1**3 / 16 + 41 * N1**4 / 180, 13 * N1**2 / 48 - 3 * N1**3 / 5 + 557 * N1**4 / 1440,
     61 * N1**3 / 240 - 103 * N1**4 / 140, 49561 * N1**4 / 161280]
H_INVERSE = [N1 / 2 - 2 * N1**2 / 3 + 37 * N1**3 / 96 - N1**4 / 360, N1**2 / 48 + N1**3 / 15 - 437 * N1**4 / 1440,
             17 * N1**3 / 480 - 37 * N1**4 / 840, 4397 * N1**4 / 161280]


def to_utm(lat, offset, north):
    """Easting and northing of a latitude and a longitude relative to the central meridian, in degrees."""
    phi, lam = rad(lat), rad(offset)
    q = asinh(tan(phi)) - E1 * atanh(E1 * sin(phi))
    beta = atan(sinh(q))
    eta0, xi0 = atanh(cos(beta) * sin(lam)), atan(tan(beta) / cos(lam))
    xi = xi0 + sum(h * sin(2 * i * xi0) * cosh(2 * i * eta0) for i, h in enumerate(H, 1))
    eta = eta0 + sum(h * cos(2 * i * xi0) * sinh(2 * i * eta0) for i, h in enumerate(H, 1))
    return 500_000 + K0 * B0 * eta, (0 if north else 10_000_000) + K0 * B0 * xi


@cache
def from_utm(easting, northing, north):
    """The inverse of to_utm."""
    eta = (D(easting) - 500_000) / (B0 * K0)
    xi = (D(northing) - (0 if north else 10_000_000)) / (B0 * K0)
    xi0 = xi - sum(h * sin(2 * i * xi) * cosh(2 * i * eta) for i, h in enumerate(H_INVERSE, 1))
    eta0 = eta - sum(h * cos(2 * i * xi) * sinh(2 * i * eta) for i, h in enumerate(H_INVERSE, 1))
    beta = asin(sin(xi0) / cosh(eta0))
    q0 = q = asinh(tan(beta))
    for _ in range(12):
        q = q0 + E1 * atanh(E1 * sinh(q) / cosh(q))
    return deg(atan(sinh(q))), deg(asin(sinh(eta0) / cosh(eta0) / cos(beta)))


def zone_of(lat, lng):
    """UTM zone with the exceptions at Norway and Svalbard (NGA.STND.0037)."""
    if 56 <= lat < 64 and 3 <= lng < 12:
        return 32
    if lat >= 72 and 0 <= lng < 42:
        return 31 if lng < 9 else 33 if lng < 21 else 35 if lng < 33 else 37
    return floor((lng + 180) / 6) + 1


def zone_edges(zone, lat):
    """West and east edge of the zone at a latitude, relative to its central meridian, or None without a zone."""
    central = 6 * zone - 183
    if 56 <= lat < 64 and zone in (31, 32):
        west, east = {31: (0, 3), 32: (3, 12)}[zone]
    elif lat >= 72 and 31 <= zone <= 37:
        if zone % 2 == 0:
            return None
        west, east = {31: (0, 9), 33: (9, 21), 35: (21, 33), 37: (33, 42)}[zone]
    else:
        west, east = central - 3, central + 3
    return west - central, east - central


def reference(zone, north, easting, northing, size):
    """MGRS reference of the square with this south-west corner."""
    columns = ["STUVWXYZ", "ABCDEFGH", "JKLMNPQR"][zone % 3]
    rows = "ABCDEFGHJKLMNPQRSTUV"
    band = "CDEFGHJKLMNPQRSTUVWX"[min(19, (floor(from_utm(easting, northing, north)[0] + EQUAL) + 80) // 8)]
    digits = {1000: 2, 10_000: 1}[size]
    return (f"{zone:02d}{band}{columns[easting // 100_000 - 1]}"
            f"{rows[(northing // 100_000 + (0 if zone % 2 else 5)) % 20]}"
            f"{easting % 100_000 // size:0{digits}d}{northing % 100_000 // size:0{digits}d}")


def square(lat, lng, size):
    """Layer 1: the reference of the cell and its edge (whitepaper, "Grid" and "Cells at zone boundaries")."""
    lat, lng = D(lat), D(lng) if lng != 180 else D(-180)
    zone, north = zone_of(lat, lng), lat >= 0
    easting, northing = to_utm(lat, lng - (6 * zone - 183), north)
    # On the central meridian and on the equator the result is exact, whatever the series.
    if lng == 6 * zone - 183:
        easting = D(500_000)
    result, edge = merge(zone, north, floor(easting / size) * size, floor(northing / size) * size, lat, size)
    for v, axis in [(easting, 0), (northing, 1)]:
        line = floor(v / size) * size
        for border, side in [(line, -1), (line + size, 0)]:
            # Beyond this line lies another square. It counts only if its points belong to another cell.
            other = [floor(easting / size) * size, floor(northing / size) * size]
            other[axis] = border + side * size
            if abs(v - border) < edge and merge(zone, north, *other, lat, size)[0] != result:
                edge = abs(v - border)
    return reference(zone, north, *result, size), edge


def merge(zone, north, e, n, lat, size):
    """South-west corner of the complete square that takes the points of the square (e, n) at the latitude lat."""
    edge = INFINITY
    west, east = zone_edges(zone, lat)
    layout = [lat >= 56, lat >= 64, lat >= 72]

    def corners():
        return [from_utm(e + a, n + b, north) for a in (0, size) for b in (0, size)]

    def beyond(corner, bounds):
        """Metres by which a corner lies outside the zone edges, negative inside, None exactly on the edge."""
        c_lat, off = corner
        metres = DEGREE * cos(rad(c_lat)) * max(bounds[0] - off, off - bounds[1])
        return None if abs(metres) < EQUAL else metres

    # Rule 2: a meridian cuts the square. It counts toward the next one in the direction of the central meridian.
    while True:
        out = [b for c in corners() if (b := beyond(c, (west, east))) is not None]
        edge = min([edge] + [abs(b) for b in out])
        if max(out) < 0:
            break
        e += size if e < 500_000 else -size
    # Rule 3: a parallel cuts the square. It counts toward the next one away from the parallel.
    while True:
        step = 0
        for corner in corners():
            c_lat = corner[0]
            for parallel in (-80, 56, 64, 72, 84):
                edge = min(edge, abs(c_lat - parallel) * DEGREE)
            if c_lat >= 84 or c_lat < -80:
                step = -size if c_lat >= 84 else size
            elif [c_lat >= 56, c_lat >= 64, c_lat >= 72] != layout:
                bounds = zone_edges(zone, c_lat)
                out = None if bounds is None else beyond(corner, bounds)
                if out is not None:
                    edge = min(edge, abs(out))
                if bounds is None or (out is not None and out > 0):
                    step = -size if c_lat > lat else size
        if step == 0:
            return (e, n), edge
        n += step


class Strip:
    """One strip of layer 3 for one side length (whitepaper, "Cells", steps 1 to 4)."""

    def __init__(self, south, side):
        self.south, self.s = south, D(side)
        self.cos_mid = cos(rad(south + D("0.5")))
        self.half = R * self.cos_mid * PI
        self.width = D(3).sqrt() * self.s
        self.height = DEGREE
        low = 0
        while self.s * (3 * low - 2) < 0:
            low += 1
        high = low
        while self.s * (3 * (high + 1) + 2) / 2 <= self.height:
            high += 1
        self.low, self.high = low, high

    def plane(self, lat, lng):
        return R * self.cos_mid * rad(lng), R * rad(lat - self.south)

    def degrees(self, x, y):
        """Latitude and longitude of a point of the plane."""
        return self.south + deg(y / R), deg(x / (R * self.cos_mid))

    def centre(self, r, q):
        return self.width * (q + D(r) / 2), self.s * 3 * r / 2

    def nearest(self, x, r):
        """Nearest column of row r, on a tie the smaller one, and the distance from the tie."""
        v = x / self.width - D(r) / 2
        q = floor(v)
        tie = v - q - D("0.5")
        return q + (tie > EQUAL), abs(tie) * self.width

    def inside(self, r, q):
        """The nearest column whose hexagon the 180th meridian does not cut, and how close that decision is."""
        v = self.half / self.width - D("0.5")
        first, last = -floor(v + D(r) / 2), floor(v - D(r) / 2)
        edge = min(abs(b - round(b)) for b in (v + D(r) / 2, v - D(r) / 2)) * self.width
        return min(max(q, first), last), edge

    def number(self, r, q):
        return (self.south + 90) * 2**24 + (r + 2) * 2**16 + q + 32768

    def cell(self, x, y):
        """Number of the cell of a point of the plane, and its edge."""
        r0 = floor(y / (self.s * 3 / 2))
        near = []
        for r in range(r0 - 1, r0 + 3):
            q0 = self.nearest(x, r)[0]
            for q in (q0 - 1, q0, q0 + 1):
                cx, cy = self.centre(r, q)
                near.append(((x - cx) ** 2 + (y - cy) ** 2, r, q))
        best = min(d for d, _, _ in near)
        _, r, q = min((n for n in near if n[0] - best < EQUAL), key=lambda n: n[1:])

        def target(r, q):
            row = min(max(r, self.low), self.high)
            q, edge = (q, INFINITY) if row == r else self.nearest(x, row)
            q, meridian = self.inside(row, q)
            return (row, q), min(edge, meridian)

        result, edge = target(r, q)
        cx, cy = self.centre(r, q)
        for d, r2, q2 in near:
            if target(r2, q2)[0] != result:
                ox, oy = self.centre(r2, q2)
                # Distance from the line on which both centres are equally far away.
                edge = min(edge, (d - best) / (2 * ((ox - cx) ** 2 + (oy - cy) ** 2).sqrt()))
        return self.number(*result), edge

    def collect(self, x, y, radius, found):
        """Adds the cells of step 3 and 4 of the candidate set, returns their edge."""
        edge = INFINITY
        for r in range(floor((y - radius) / (self.s * 3 / 2)) - 1, floor((y + radius) / (self.s * 3 / 2)) + 3):
            mid = self.nearest(x, r)[0]
            reach = floor(radius / self.width) + 2
            for q in range(mid - reach, mid + reach + 1):
                cx, cy = self.centre(r, q)
                h, s = self.width / 2, self.s
                part = [(cx, cy + s), (cx - h, cy + s / 2), (cx - h, cy - s / 2), (cx, cy - s), (cx + h, cy - s / 2),
                        (cx + h, cy + s / 2)]
                for axis, bound, sign in [(1, D(0), 1), (1, self.height, -1), (0, -self.half, 1), (0, self.half, -1)]:
                    part = clip(part, axis, bound, sign)
                if not part:
                    continue
                away = distance(part, x, y)
                edge = min(edge, abs(away - radius))
                if away > radius:
                    continue
                row = min(max(r, self.low), self.high)
                first = last = q
                if row != r:
                    first, a = self.nearest(max(min(p[0] for p in part), x - radius), row)
                    last, b = self.nearest(min(max(p[0] for p in part), x + radius), row)
                    edge = min(edge, a, b)
                first, a = self.inside(row, first)
                last, _ = self.inside(row, last)
                edge = min(edge, a)
                found.update(self.number(row, c) for c in range(first, last + 1))
        return edge


def clip(part, axis, bound, sign):
    """Part of a convex polygon with sign * coordinate >= sign * bound."""
    out = []
    for i, p in enumerate(part):
        before = part[i - 1]
        a, b = sign * (before[axis] - bound), sign * (p[axis] - bound)
        if (a < 0) != (b < 0):
            t = a / (a - b)
            out.append(tuple(u + t * (v - u) for u, v in zip(before, p)))
        if b >= 0:
            out.append(p)
    return out


def distance(part, x, y):
    """Distance of a point from a convex polygon, 0 inside. The corners go around counter-clockwise."""
    inside, nearest = True, INFINITY
    for i, (px, py) in enumerate(part):
        ex, ey = part[(i + 1) % len(part)][0] - px, part[(i + 1) % len(part)][1] - py
        dx, dy = x - px, y - py
        inside &= ex * dy - ey * dx >= 0
        length = ex * ex + ey * ey
        t = min(max((dx * ex + dy * ey) / length, D(0)), D(1)) if length else D(0)
        nearest = min(nearest, ((dx - t * ex) ** 2 + (dy - t * ey) ** 2).sqrt())
    return D(0) if inside else nearest


def hexagon(lat, lng, side):
    """Layer 3: the number of the cell and its edge."""
    lat, lng = D(lat), D(lng) if lng != 180 else D(-180)
    strip = Strip(floor(lat), side)
    return strip.cell(*strip.plane(lat, lng))


def stretch(strip, lat, rho):
    """The factor sigma of the candidate set."""
    return max(D(1), strip.cos_mid / cos(rad(min(abs(D(lat)) + deg(rho / R), D(89)))))


def candidates(lat, lng, side, rho):
    """The candidate set (whitepaper, "Candidate set", steps 1 to 5) and its edge."""
    lat, lng, rho = D(lat), D(lng) if lng != 180 else D(-180), D(rho)
    delta = deg((rho + D("0.001")) / R)
    found, edge = set(), INFINITY
    for end in (lat - delta, lat + delta):
        edge = min(edge, abs(end - round(end)) * DEGREE)
    for south in range(max(floor(lat - delta), -80), min(floor(lat + delta), 83) + 1):
        strip = Strip(south, side)
        x, y = strip.plane(lat, lng)
        for turn in (-2, 0, 2):
            edge = min(edge, strip.collect(x + turn * strip.half, y, stretch(strip, lat, rho) * rho + D("0.001"), found))
    return sorted(found), edge


def to_float(lat, lng):
    """The nearest binary floating-point numbers, as an application holds the position."""
    return float(lat), float(lng)


def before(v):
    """The largest binary floating-point number below v."""
    return math.nextafter(v, -math.inf)
