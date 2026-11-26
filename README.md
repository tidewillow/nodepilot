# nodepilot

Turn a proxy subscription into a clean Clash/Mihomo configuration and a readable
Markdown health report. nodepilot parses **VLESS, VMess, Trojan, Shadowsocks, and
Hysteria2** links, checks endpoint reachability, drops dead nodes, and orders the
remaining nodes by measured latency.

Runtime dependencies are just **requests + PyYAML** and the Python standard library.
Use **Python 3.10+**. Target a recent **Mihomo** client: legacy Clash builds may not
support VLESS, REALITY, or Hysteria2.

## Install

From this directory:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m nodepilot --help
```

On Windows, activate the environment with `.venv\Scripts\activate`.

To also install the `nodepilot` command:

```bash
pip install -e .
nodepilot --help
```

## Usage

Read a local base64 subscription, creating the output directory if needed:

```bash
python -m nodepilot --input subs.txt --output out/clash.yaml --report out/report.md
```

Download a subscription over HTTP(S):

```bash
python -m nodepilot --url 'https://provider.example/subscription?token=YOUR_TOKEN' \
  --output out/clash.yaml --report out/report.md
```

With default output paths (`./clash.yaml` and `./report.md`):

```bash
python -m nodepilot --input subs.txt
```

Use fewer concurrent probes, a shorter timeout, and optional server geolocation:

```bash
python -m nodepilot --input subs.txt --workers 4 --timeout 3 --geo \
  --output out/clash.yaml --report out/report.md
```

`--input` and `--url` are mutually exclusive. Plain-text share-link lists also
work. Base64 may use either alphabet, omit padding, or span multiple lines.
Blank lines and `#` comment lines in the decoded list are ignored. Malformed or
unsupported links produce sanitized warnings and a skipped-lines section in the
report. Skipped lines do not count as parsed nodes; an entirely unusable
subscription is an error. Duplicate names and names reserved for built-in
policies or generated groups are given numeric suffixes.

Existing output files are replaced. The input file cannot also be an output,
and the YAML and report must have distinct paths. Generated YAML contains proxy
credentials; keep it and your subscriptions private.

### What the checks mean

- Each node gets a **TCP connect** measurement with a **5-second deadline**,
  including DNS and attempts across resolved addresses. Connections use the
  operating system's normal routing; no proxy tunnel is established.
- Nodes using ordinary TLS also get a separate **5-second TLS handshake**
  deadline on the connected socket. The configured SNI and ALPN are used.
  Certificates are verified unless the share link explicitly enables insecure
  TLS. `--timeout` can shorten each deadline, up to the default maximum of 5.
- A failed TCP check or applicable TLS handshake marks the node **dead**.
  **Working** means these endpoint checks passed. It does **not** establish that
  UUIDs/passwords are accepted or that forwarding, WS, or gRPC actually works.
- Ranking uses **TCP + TLS time**, or TCP alone when TLS is not applicable.
  Different transports therefore have different measurement costs. TLS setup
  time excludes local SSL-context creation. Timings are observations, not a
  throughput or proxy performance benchmark.
- **Hysteria2 is QUIC/UDP-based.** With the requested stdlib-only probes, nodepilot
  can only apply a TCP reachability heuristic on its advertised port; it cannot
  measure the QUIC TLS handshake. A working UDP-only server can be classified
  dead, and an unrelated TCP listener can yield a false positive. The report
  labels this limitation explicitly.
- **REALITY** receives an ordinary TLS handshake probe with SNI; REALITY
  authentication and browser fingerprint emulation are out of scope. A valid
  REALITY node may fail this heuristic too.
- **Server IP** comes from the connected socket. Server geography is `unknown`
  by default. `--geo` sends public server IPs to **ipwho.is** over HTTPS; private
  IPs, API failures, and unavailable data stay `unknown`. Geo failure never
  changes working/dead status. No real **exit IP** is measured; it is always
  `unknown`. Server geography must not be interpreted as exit geography.

URL downloads use a 5-second connect timeout and a 15-second read timeout.
Optional geo lookups use the probe timeout. Up to 10 nodes are tested concurrently
by default (`--workers` accepts 1–64).

### Supported share-link settings

| Protocol | Supported input/settings |
| --- | --- |
| VLESS | UUID, TCP/WS/gRPC/HTTP/H2, TLS/SNI/ALPN, HTTP Upgrade, REALITY public key/short ID, `xtls-rprx-vision` |
| VMess | Base64 JSON share links, UUID, alter ID, cipher, TCP/WS/gRPC/HTTP/H2, TLS/SNI/ALPN |
| Trojan | Password, TCP/WS/gRPC, HTTP Upgrade, TLS/SNI/ALPN |
| Shadowsocks | SIP002 base64 user-info, percent-encoded clear user-info, legacy whole-link base64, IPv6 servers |
| Hysteria2 / hy2 | Optional auth or `user:pass`, SNI, insecure TLS, ALPN, Salamander obfuscation, SHA-256 certificate pin |

Shadowsocks plugins, XHTTP, ECH, Hysteria2 port hopping, and VLESS encryption
extensions are not supported. Recognized unsupported settings are rejected
rather than silently translated. Unknown provider-specific metadata is ignored.
The generated file is a starting configuration, not a replacement for an
existing client's custom DNS, routing, or TUN setup.

### Generated configuration

`proxies` contains only nodes that passed the endpoint checks, fastest first.
The `Auto` group uses Mihomo's `url-test` against Google's `generate_204`
endpoint every 300 seconds; these later checks run **through** the proxies in
Mihomo, independently of nodepilot's TCP/TLS measurements. The `Proxy` group
lets you manually choose `Auto`, an individual node, or `DIRECT`.

Basic rules send loopback/private ranges directly and all other traffic to
`Proxy`. If every node is dead, `proxies` is empty and `Auto` contains `REJECT`,
so the default choice rejects unmatched traffic. `DIRECT` remains an explicit
manual option, and private-network rules still go direct. A completed all-dead
run still exits successfully and writes both outputs.

Exit codes: **0** = completed (including all dead), **2** = invalid arguments,
input, or output error, **130** = interrupted.

## Sample report

An illustrative report excerpt; the bundled fixture uses intentionally
unreachable loopback endpoints, so its actual results will normally all be dead:

```markdown
# nodepilot report

- Total nodes: **3**
- Working: **2**
- Dead: **1**
- Fastest node: **Example Trojan** (30.50 ms)

| Name | Protocol | Latency | TCP | TLS | Status | Server IP | Server geo | Details |
| --- | --- | ---: | ---: | ---: | --- | --- | --- | --- |
| Example Trojan | trojan | 30.50 ms | 18.00 ms | 12.50 ms | working | 203.0.113.10 | unknown | — |
| Example SS | ss | 45.00 ms | 45.00 ms | — | working | 203.0.113.20 | unknown | — |
| Example VLESS | vless | — | — | — | dead | unknown | unknown | TCP timed out |
```

The full generated report also explains the measurements and protocol caveats.

## Offline tests and sample run

Install test dependencies and run the suite:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

All unit tests run offline. They mock TCP, DNS, TLS, HTTP subscription fetching,
and geolocation; guards reject unexpected socket/HTTP access. Tests cover all
five link types, malformed links, IPv6, unique naming, YAML sorting/filtering,
report rendering, timeouts, and both CLI input modes.

Run the real CLI against the small base64 fixture:

```bash
python -m nodepilot --input tests/fixtures/subscription.txt \
  --output out/clash.yaml --report out/report.md
```

The decoded links are in `tests/fixtures/links.txt`. All five examples use
fictional credentials and `127.0.0.1:1`; no public proxy or external lookup is
needed. Normally the command prints:

```text
Testing 5 nodes (timeout: 5s per phase)...
Total: 5 | Working: 0 | Dead: 5
Config: out/clash.yaml
Report: out/report.md
```

If a local service happens to listen on port 1, results may differ. Use your own
subscription to measure real endpoints.

## License

MIT — see [LICENSE](LICENSE).
