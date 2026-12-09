# Data License & Attribution (`data/tz_grid.bin`)

The Rust source code in `crates/kestrel-geotz/src/` is dual-licensed under
Apache-2.0 OR MIT (adapted from `geotz-embedded`, BSD-3-Clause, Copyright (c) 2026
Off by One / John Stockdale).

The embedded timezone grid binary (`data/tz_grid.bin`) is derived from two sources
and carries their terms:

## Timezone boundaries — Open Database License (ODbL) 1.0

The 0.1-degree RLE-compressed grid is derived from
[timezone-boundary-builder](https://github.com/evansiroky/timezone-boundary-builder)
(Evan Siroky and contributors), extracted from OpenStreetMap and published under the
[Open Database License 1.0](https://opendatacommons.org/licenses/odbl/1-0/):

> Timezone boundaries © OpenStreetMap contributors, via timezone-boundary-builder (ODbL 1.0).
> https://www.openstreetmap.org/copyright

## UTC offsets and daylight-saving rules — Public Domain

Standard UTC offsets and DST transition rules originate from the
[IANA Time Zone Database](https://www.iana.org/time-zones) (public domain).
