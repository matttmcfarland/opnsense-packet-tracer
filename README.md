# packet-tracer for OPNsense

"Would this packet get through, and if not, which rule stops it?"

`packet-tracer` answers that on an OPNsense firewall, in the style of Cisco ASA's
`packet-tracer input ...`. You describe a packet. The tool walks it through pf the way the
kernel would and prints one phase per step: the state lookup, port forwards and NAT, the
route and any `route-to` gateway, and the filter rule that decides in each direction.

It reads the live ruleset and changes nothing. It sends no packets and needs no root.

```
$ packet-tracer input IoT tcp 192.168.30.20 192.168.1.5 22
...
Phase: 6
Type: ACCESS-LIST
Subtype: in on IoT (opt3, igc1_vlan30)
Result: DROP
Config:
  @698 block drop in quick on igc1_vlan30 inet from any to <rfc1918:3> label "3b6cb2c1-..."
    description: deny-iot-rfc1918
    counters: 801 evaluations, 623 packets, 0 states now, 0 created
Additional Information:
  decided by @698 (quick match)
  block style: drop
  1 earlier non-quick rule(s) also matched and were overridden: @16
  closest pass rules for this in on IoT (opt3, igc1_vlan30):
    @322 "allow-iot-airplay": destination port 22 is not 49152:65535
    @498 "Allow IoT to the DMZ": destination 192.168.1.5 is not in <webservers>
    @704 "allow-iot-ssh-admin" matches, but @698 (quick) decides first

Result:
  packet: tcp 192.168.30.20:54321 -> 192.168.1.5:22
  input-interface: IoT (opt3, igc1_vlan30)
  input-status: up
  Action: drop
  Drop-reason: inbound rule @698 "deny-iot-rfc1918"
```

When a packet is dropped, the tool also lists the **closest pass rules**: the pass rules on
that interface that fail on exactly one condition, and what that condition is. It also lists
pass rules that would match but sit below the quick rule that decided. That is usually the
rule you meant to write, or the one in the wrong place.

## Usage

```
packet-tracer input <iface|auto|self> tcp|udp <src> [<sport>] <dst> <dport> [detailed] [json]
packet-tracer input <iface|auto|self> icmp <src> [<type> [<code>]] <dst>   [detailed] [json]
packet-tracer input <iface|auto|self> <proto> <src> <dst>                  [detailed] [json]
packet-tracer batch < queries
```

- **iface**: the interface description, opt key or device (`LAN`, `opt1`, `igc1_vlan20`).
  `auto` uses the interface the source routes through. `self` traces a packet that the
  firewall itself sends.
- **src/dst**: an IP address or a hostname (resolved on the firewall). IPv4 and IPv6.
- **sport**: 54321 if you leave it out. If you give it, the tool also looks for that exact
  flow in the live state table.
- **detailed**: lists every rule that matched, not only the one that decided.
- **json**: machine-readable output. The exit status is 0 when the packet is allowed and 1
  when it is dropped, so scripts can assert on reachability.
- **--flags=SA**: TCP flags of the packet (default `S`, the first packet of a connection).

Examples:

```
packet-tracer input LAN tcp 192.168.1.50 192.168.20.30 443
packet-tracer input IoT udp 192.168.30.25 54000 9.9.9.9 53 detailed
packet-tracer input WAN tcp 203.0.113.9 40000 198.51.100.10 443     # port forward from outside
packet-tracer input auto icmp 192.168.30.25 192.168.1.1
packet-tracer input self udp 198.51.100.10 9.9.9.9 53                 # the firewall's own traffic
```

### Batch mode

`packet-tracer batch` reads one query per line from stdin: the words you would put after
`input`. Blank lines and `#` comments are skipped. Each query prints one JSON line,
`{"query": ..., "result": ...}`, or `{"query": ..., "error": ...}` for a query that doesn't
parse; the batch carries on after an error. The rules, interfaces, tables, routes and states
are read once and shared, so 300 queries take about 18 seconds instead of about 10 minutes.
This makes it practical to keep a file of "must allow / must drop" flows and check it after
every rule change.

## Phases

| Phase | What it checks |
|---|---|
| INPUT-INTERFACE | Whether the interface is up or pf-`skip`ped, whether the source routes back through another interface, and which pf tables and aliases contain the source and destination |
| FLOW-LOOKUP | The live state table: an exact flow match, or other states between the same hosts |
| NORMALIZE / INSPECT | Scrub rules that apply, and whether Suricata (IDS or inline IPS) or Zenarmor sits on the interface |
| UN-NAT | `rdr` port forwards, then inbound `binat`; first match wins, as in pf |
| ROUTE-LOOKUP | `route get` for the destination after translation, or local delivery to the firewall |
| ACCESS-LIST in | The filter rules: last match wins and `quick` stops. Shows the deciding rule with its description and counters, and the matches it overrode |
| POLICY-ROUTE | A `route-to` on the deciding rule overrides the routing table; for gateway groups every member is listed |
| NAT | Outbound `binat`, then `nat`, on the egress interface |
| ACCESS-LIST out | The filter rules again, now seeing the translated source (pf translates before it filters) |
| FLOW-CREATION | Whether a state is created for the return traffic |
| PATH-SELECTION | Only when [pathsel](#whats-next-pathsel) is installed: what it decides for the flow, checked against the pf rule that decided |

## Install

Requirements: OPNsense (tested on 26.7) and a shell user in the **wheel** group. On OPNsense,
users in the `admins` group are in wheel. The tool uses the Python 3 that ships with OPNsense
and nothing else, so there is nothing to install with `pkg`.

On the firewall:

```
mkdir -p ~/bin
fetch -o ~/bin/packet-tracer https://raw.githubusercontent.com/matttmcfarland/opnsense-packet-tracer/v0.1.0/packet-tracer
chmod 755 ~/bin/packet-tracer
~/bin/packet-tracer --version
```

Or from a checkout on your workstation:

```
PT_FIREWALL=admin@192.168.1.1 ./deploy.sh
```

To run it from the workstation, use `packet-tracer-remote`, which runs the tool over ssh. It
takes the same arguments. Put `user@firewall` in `~/.config/packet-tracer/firewall` or in
`PT_FIREWALL`, and link it onto your PATH:

```
ln -s "$PWD/packet-tracer-remote" /usr/local/bin/packet-tracer
packet-tracer input auto tcp 192.168.1.50 1.1.1.1 443
```

## How it gets the data without root

OPNsense's configd socket accepts wheel members, and configd already has actions that return
what pf knows:

| Data | Source |
|---|---|
| filter and NAT rules, with `@` numbers and counters | `configctl filter diag info rules` (`pfctl -vvsr` / `-vvsn`) |
| rule label → description | `configctl filter list rule_ids` |
| table membership | `configctl filter find_table_references <ip>` (`pfctl -Ttest` on every table, so it is exact, CrowdSec, GeoIP and URL tables included) |
| live states | `configctl filter list states` |
| pf `skip` interfaces | `configctl filter diag info interfaces` |

The rest comes from `ifconfig -a` (dynamic addresses such as `(self)` and `(opt1:network)`,
and interface groups), `route -n get`, `/conf/config.xml` (interface names, alias
descriptions, IDS interfaces; readable by wheel) and Zenarmor's `workers.map`.

The rules are then evaluated with pf's own semantics: rdr and binat before inbound filtering,
last match wins unless `quick`, `route-to` overrides the routing table, nat before outbound
filtering, and filter rules see translated addresses. The tool's resolution of dynamic
addresses was checked against pf's own counts (the `:N` in `(self:13)`) for every dynamic
address in a production ruleset, and they agree.

## Limits

- Rules inside anchors (such as `acme-client/*`) are visible only to root, so they are not
  evaluated. That anchor is normally empty.
- Suricata signatures, Zenarmor policies and anything in ipfw (captive portal, shaper) are
  reported as present but not simulated. CrowdSec and other table-based blocks are simulated,
  because they are pf tables.
- For round-robin gateway or NAT pools, the trace follows the first member and lists the others.
- The packet is the first packet of a connection (TCP `S`) unless you pass `--flags=`.
- Rules that use `os`, `user` or `group` cannot be evaluated for forwarded traffic; the
  output says so.

## What's next: pathsel

packet-tracer is the first piece of a larger open-source project for OPNsense: **pathsel**,
an SD-WAN path selector (per-application and per-call steering across WANs, link SLA
probing, `explain` for every decision), and an orchestrator for running it across sites.
The PATH-SELECTION phase is already here. When pathsel is installed, the trace asks it why
a flow goes where it goes and warns if pf disagrees. When pathsel is not installed, the phase
is skipped. packet-tracer will ship with pathsel once that is released; this repository stays
usable on its own.

## Development

```
python3 -m unittest discover -s tests -v
```

The tool is a single Python file with no dependencies outside the standard library.

## License

BSD 2-Clause, the same license as OPNsense. See [LICENSE](LICENSE).
