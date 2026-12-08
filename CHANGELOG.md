# Changelog

## 0.1.0 (2026-12-08)

First public release.

- `packet-tracer input ...`: walks a described packet through the live pf ruleset in phases
  (input interface, state lookup, scrub/inspection, rdr/binat, route lookup, inbound filter,
  route-to, outbound NAT, outbound filter, state creation).
- On a drop, lists the closest pass rules (one failed condition each) and pass rules shadowed
  by an earlier quick rule.
- `batch` mode: many queries against one snapshot of the firewall, one JSON line each.
- `json` output and exit status (0 allowed, 1 dropped) for scripts.
- Optional PATH-SELECTION phase that cross-checks the SD-WAN tool pathsel, when it is installed.
- Runs as any wheel member through configd; no root and no changes to the firewall.
