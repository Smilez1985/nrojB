# Design — nrojb on the Pi Zero 2 W

What this project is, why it is built this way and where its limits are.
Evidence and measurements belong in commit messages, not here.

## 0. What nrojb is — and what it is not

Upstream Bjorn is an **offensive** security tool. nrojb is the administrative
counterpart: a vulnerability and secops scanner for **the network of its owner**.

**Decision (04.12.2026):** the two cannot be mixed in one default. A tool that
guesses passwords while calling itself a scanner is an attack tool with a friendly
README. So the inherited attack actions are switched off by default:

- `attack_actions_enabled: false` drops thirteen of eighteen actions before they are
  loaded: the six brute forces (SMB, FTP, Telnet, SQL, SSH, RDP), the five steal
  actions and `ZombifySSH`.
- The attack code **stays in the tree** (decision 04.12.2026): deleting it would
  throw away working machinery and the way back. It is gated at load time instead —
  whoever wants it sets one switch, and the log names what was skipped and why.
- Turning it on is announced: a warning at start lists the thirteen actions and
  says that the device is no longer a pure scanner.
- The switch reads `false`, `"false"`, `"nein"` and `0` as off; only `true`, `"ja"`,
  `"on"` and `1` count as on. A hand-written config should not be able to arm the
  tool by accident.
- What runs: inventory, service and version detection, vulnerability scan,
  classification of findings, recommendation per product.

Everything else in this document is written from that stance. If a future change
would make the default again "attack first, report second", it contradicts this
section, and the section wins.

## 1. Where it comes from

nrojb grew out of a fork of [infinition/Bjorn](https://github.com/infinition/Bjorn)
(base `42f1dc3`, version 1.0.0 alpha 2) and has since become its own project:
the scanner role, the finding pipeline, the checks and the reporting layer were
built here, and the repository is
[github.com/Smilez1985/nrojB](https://github.com/Smilez1985/nrojB). The
ancestor is credited in README and LICENSE and is not tracked any more — there
is no upstream mirror and no patch series waiting to go upstream.

The **installer** (`install/install-nrojb.sh`) belongs here: it sets the scanner
up. What does not set the scanner up — operational monitoring, remote access —
lives outside this repository.

### Branch model

There is one line, `main`. A change becomes a commit on a branch (or directly
on `main` for small work), runs through CI — tests, ruff, ty, shellcheck,
actionlint — and is merged when green. `VERSION` in the repository root is the
version; `changelog.md` names what changed per version; a release cut is tagged
`vX.Y.Z` once it has run on real hardware.

## 2. Hardware
The Pi Zero 2 W needs **no** change: same armhf userland, same GPIO header,
same 512 MB as the Zero W. Anyone looking for a difference here is looking in
the wrong place.

The **panel** needed the change: the three-colour version of the 2.13 inch
display (`epd2in13b_V4`) is missing upstream, and its driver expects two
buffers.

### Display: capability instead of name

The driver announces its type through a module constant:

```python
DUAL_PLANE = True
```

`epd_helper` reads that constant and, when present, passes a second plane to
`display(black, red)`. Drivers without the flag keep the existing single-plane
path unchanged. Behaviour therefore hangs on a property of the driver, not on a
list of file names that somebody has to maintain.

The second plane is used for three values only (vulnerabilities, credentials,
zombies) and only when they are not `0`. Everything else stays black — red
areas on e-ink cost contrast elsewhere.

**A three-colour panel has no partial update.** Its `init` selects a fast
waveform that only partly drives out the previous image, so without `Clear()`
the new frame is drawn on top of the old one — text over text, unreadable.
Measured 05.12.2026: "IDLE" and "NetworkScanner" on the same line, message lines
doubled. `display_full()` therefore does `init` → `Clear` → `display`, and the
first frame after a restart clears too (the last frame stays on the glass across
a power cycle). The price is seconds of flicker per refresh; frames are rare,
so it is paid without argument.


### The panel is measured, not read from the config

`epd_type` in the configuration is a **hint, never the truth**. On 05.12.2026 it
said `epd2in13_V4` while the fitted panel was the three-colour variant: the wrong
driver loaded, the red plane was never written, and each frame was drawn over
the previous one.

Why not simply read the panel's ID: it cannot. Measured on the device, every read
command (`0x2F`, `0x2E`, `0x2D`, `0x27`, `0x20`, `0x2B`) returns `00 00 00 00`,
and so does clocking bytes with no command at all — MISO is not connected. A
panel that cannot introduce itself must not be "identified" by a guess.

What is measurable: **how long a refresh takes**. `Clear()` on the three-colour
2.13" panel took 18.03 s, `display()` 18.04 s; a single-plane panel takes about
2 s. The duration belongs to the glass, not the driver, so it also measures the
panel when the wrong driver is loaded.

The rule that follows: measure the colour class, then load only a driver that
matches it — and if more than one candidate matches (V2/V3/V4 are all 122x250
single-plane), the configuration may only *confirm* one of them. If nothing is
unambiguous, **no driver is loaded** and the reason is logged; `OhnePanel` then
swallows the frames. No picture beats a wrong one.

A HAT ID EEPROM, where present, outranks everything else — it is the only source
the panel itself provides. The result is kept in `data/state/panel.json` and
re-measured when the driver file changes or after 30 days.

## 3. Scanning
The scanner finds hosts and ports. Everything else hangs off that: brute force
per service, theft after a successful login, the zombie record afterwards.

**The vulnerability pass runs by default.** It was off (`scan_vuln_running:
false`), so the counter on the display could only ever show zero while the
capability was there - measured against this box's own SSH, `vulners.nse`
returns CVEs without an API key.

**The vulnerability pass has its own schedule.** It used to sit in the branch
that only runs when a cycle finds nothing to do. With real wordlists there is
always something to do: measured on 01.12.2026 the orchestrator spent over an
hour in an SMB brute force against a single host and the pass never began. It is
now a method with its own interval, called at the top of every cycle.

**Ports are re-read immediately before the check.** The scanner reports what was
open when the host was last seen; a service that opened in between would be
invisible to the check. So the vulnerability pass does a short port scan itself
and works from that result.

**Every action names the program it needs.** `smbclient` for SMB, `xfreerdp` for
RDP, `paramiko` for SSH, `ftplib` for FTP, `pymysql` for SQL, the bundled client
for Telnet. A missing program is reported as *unavailable*, not as *failed*: an
attempt that did not work and a capability that does not exist are two different
statements, and the display must not blur them.

## 4. Security concept
Bjorn is an offensive tool with a web server. Both together mean: whoever
reaches the server can drive the device (`/reboot`, `/shutdown`,
`/clear_files`, `/restore`, `/execute_manual_attack`).

1. **Access only with a login.** HTTP Basic auth on every GET and POST,
   compared with `hmac.compare_digest` so response timing does not leak the
   password.
2. **When in doubt, deny.** With authentication enabled and no password set,
   every request is refused and the reason logged. An unconfigured device is
   unusable over the network, not open.
3. **Static files from `web/` only.** Everything else in the working directory
   (`data/` with loot and credentials, `config/`, `backup/`, `.git`, the Python
   sources) is unreachable over HTTP.
4. **Remote access comes after authentication.** A Tailscale connection to an
   unprotected interface attaches the device to a whole network, not to one
   machine. The order is part of the concept, not a preference.
5. **No secrets in the repository.** Passwords, keys and home-network addresses
   belong to the install on the device, not to a file that gets pushed.
6. **The login is changed where it is used.** The config page has a small
   password form (`POST /config/password`, behind the same Basic auth): it
   asks for the current password again, requires at least 8 characters and a
   repeated entry, refuses the user name as password, and writes only
   `web_auth_password` into `config/local.json` (atomic, mode 0600) - the same
   file the login reads. The running config is updated at once, so the next
   request already needs the new password.

## 5. Self-protection
A device scanning the network it sits in has to exclude itself. Two locks
apply: the MAC blacklist (existing, own wireless address) and the IP blacklist
(new, all own IPv4 addresses, resolved at startup).

The second one is necessary because a host scanned before the device had an
ARP entry for itself ends up in the NetKB **without a MAC** — the MAC lock
cannot catch it. That is exactly how the device brute-forced its own SSH and
copied its own loot.

**Loot recursion:** when searching for files, paths already inside a loot
folder are skipped. Without that, every scan copies the previous scan's loot
and the folders get deeper on every run.

## 6. Logging
Bjorn writes its module logs to **`data/logs/`**, inside the project's data
directory, not to `/var/log`. That stays, deliberately: on systems with a
volatile system log (DietPi's `ramlog` puts all of `/var/log` into RAM) the
evidence is gone after the next reboot. The logs this project's findings came
from live exactly there.

The **service output** follows the same rule: the systemd unit writes with
`StandardOutput=append:…/data/logs/service.log` instead of only to the journal.
Traceability then hangs on our unit, not on the host's log policy;
`journalctl -u bjorn` stays available on top.

**Cap:** `logrotate` 5 MB × 2 for `service.log`, the same bound as the module
logs (`RotatingFileHandler`, 5 MB × 2). Without a cap the file grows without
limit on a card that is supposed to last years.

**Rule:** whoever looks for logs looks in `data/logs/`. Whoever wants them
elsewhere changes the unit — not the operating system. An adaptation that
rebuilds the host's `/var/log` is not a Bjorn adaptation.

## 7. Zombies
A zombie is a host whose SSH credentials work. `actions/zombify_ssh.py` records
it: it appends one timestamped line to `~/.bjorn_zombie` on the host and writes
`data/output/zombies/<ip>.json` locally, one file per host. The counter on the
display counts those files, so it reports something true now.

**Deliberately not a backdoor:** no persistence, no tunnel, no remote control.
The marker proves the access still works and disappears with the user's home
directory. Recording is idempotent — an existing record is left alone, so a host
does not inflate the counter on every run.

## 8. History and memory
Bjorn knows only the present. Everything it learns lands in `netkb.csv`, which
is overwritten by the next scan: no first sighting, no last sighting, no
comparison. "New" means "not yet in the CSV", not "changed".

That is the largest blind spot of the tool, larger than any missing action.

### Storage: SQLite, with a Markdown export

`data/state/nrojb.db`, one file, written after every run.

SQLite rather than Markdown because the requirements are queries, not prose:
per host the last state, the diff to the previous run, the history of one port,
the credentials that appeared when. Text files would mean parsing on every page
load and hand-rolled locking; SQLite gives transactions, indexes and a query
language with the standard library.

Power loss is the real risk on a Pi without a UPS, so the database runs in WAL
mode and every write is one short transaction.

A Markdown snapshot is generated next to it (`data/state/history.md`) after each
run. It is not the source of truth - it is what a human reads when the database
is gone or the tool will not start, and what ends up in a backup.

**Not** in `/var/log`: DietPi puts that directory in RAM, and a memory that
forgets on reboot is not a memory.

### What is recorded

| Table | Content |
|---|---|
| `runs` | start, end, number of hosts and ports |
| `hosts` | MAC, IP, hostname, first seen, last seen |
| `host_ports` | per run: which ports were open on which host |
| `vulns` | CVE, score, port, first seen |
| `creds` | host, service, user, password, found at |
| `zombies` | host, user, marker, recorded at |

### What counts as a change

A run is only written when something moved. "Moved" means both directions:
a host that appears, a port that opens, a CVE or credential that is new - and a
host that stops answering or a port that closes. A counter that only counts
additions reads as "quiet" when something disappeared, which is the more
interesting half.

A host that was not seen in a run gets `alive = 0` and keeps its `last_seen`;
it is not deleted. Deleting it would erase the history of that host, and the
question "when did it vanish" is exactly what the store exists for.

### What the web interface shows

A "history" page: for every host first/last sighting, open ports now against the
previous run (new, gone), CVEs new and open, credentials found. Plus the diff of
the last two runs as a summary line per host.

The point is not the archive. The point is that "new" becomes a statement about
change instead of a statement about the file.

### Keeping it small

The database grows by one row set per run. Runs older than the last N (default
500) are pruned, and the Markdown snapshot is rewritten, never appended.

## 9. Findings and recommendations
### The port list is a state, not a collection

`Ports` in `netkb.csv` is what the **last scan** found open — not everything
that was ever open. A port that was open and is now missing moves to
`Ports_weg` together with the date of the first scan that missed it
(`445@2026-12-03`), and is forgotten after `port_gedaechtnis_tage`
(default 14).

Both halves are the point. Without the removal, a second scan cannot contradict
the first: the file could only grow, a closed port stayed "open" forever, and
"did closing SMB on the box change anything?" had no answer. Without the
memory, the answer would vanish with it — you would see that something is gone,
not since when.

Two rules keep the state honest:

- **Only an answer may count as closed.** Three outcomes, not two: open, closed
  (the peer answers with RST) and **no answer** (timeout, unreachable). Silence
  about port 3306 means "not asked", not "not there". A service that is slow to
  answer is open, not closed — measured on 05.12.2026: the NAS at .86 had 445
  open while the 2 s connect timed out. Ports outside the scanned range keep
  their entry.
- **A port that comes back leaves the memory.** That corrects a scan that ran
  into a closed shell, without a human clearing the file by hand.

The date in the report comes from the history store, not from `netkb.csv`: it
knows which run last saw that port open. The two stores must not tell different
stories — the history is the audit trail, the CSV is the present.


The number on the display is not a threat indicator. It counts rows that a
vulnerability database matched against a version fingerprint. On this device
that produced "Zerologon" (a Windows Netlogon flaw) on a Linux Samba server,
because the fingerprint only said `Samba smbd 4`.

### Three tiers, and only the last one is red

| Tier | When | Meaning |
|---|---|---|
| **unverified** | the fingerprint carries no exact version (`Samba smbd 4`) | a family match, not a finding |
| **conditional** | the CVE needs a known option (DNSSEC, DHCP split relay, SMBv1) and we know the setting | only reachable if that option is on |
| **confirmed** | exact version, inside the affected range | worth acting on |

The tool must say which tier it is talking about. A red number that mixes all
three teaches the user to ignore red.

### Recommendations come from a table, not from a model

`advice.json` maps product and, where needed, CVE to a concrete action:
"Samba: switch SMBv1 off, update smbd", "Pi-hole FTL ≥ 6.9", "Dropbear ≥ 2025.89".
Deterministic, offline, reviewable in a diff, and it cannot invent a step that
does not exist. A language model that hallucinates a remediation is worse than
no advice at all.

### Where it shows up

- **Web interface:** per host the finding with its tier and the action.
- **Display:** when there are open findings, the speech bubble shows the top
  recommendation instead of a film quote - one line, wrapped, one per frame.
  The bottom line of the panel carries the web address
  (`http://<own IPv4>:8000`), so whoever stands in front of the device knows
  where to read the findings; the address is re-read every minute and is part
  of the frame signature, so a changed IP redraws the panel. Nothing else is
  drawn in that line: the avatar scales down (`avatar_size`, 63 px instead of
  78) and ends above it, and the two bottom counters moved up so the address
  stays readable.

### Why there is no local AI

Measured on the device: 462 MB RAM, 65 MB free, four cores. A 0.5B model at
4-bit needs more than the free memory and would answer at single-digit tokens
per second. A model does not belong on the device.

Via API it is conceivable as an *explanation* layer - turning a finding into a
sentence a non-technical user understands - never as the authority on severity
or on the fix. That stays with the table and the version comparison.

### Optional: a model as a second voice, never as the judge

The rule table decides. A model may add a sentence a non-technical user
understands - nothing else. Text from a model is marked as such in the
interface, because it cannot be verified.

**Two ways to talk, plus one that rides along:**

| Style | Endpoint | Covers |
|---|---|---|
| `openai` | `POST {base}/chat/completions` | OpenAI, DeepSeek, OpenRouter, Groq, LM Studio and any Ollama in the network (`/v1`) |
| `anthropic` | `POST {base}/v1/messages` | Anthropic and compatible gateways |

Ollama needs no third path: it speaks the OpenAI schema at `/v1`. That is the
same choice the Chimera project made, and it keeps one code path fewer.

**Choosing a model in the network.** An Ollama the discovery found also
answers which models it offers. Which of them is used is decided in three
steps:

1. **Pre-selection in the repo**: `ollama-modelle.json` lists families and
   sizes that can write a short German sentence, each with its rank and a note
   on the training data (researched on ollama.com/library, 20.12.2026). Cloud
   and embedding models are excluded; sizes are matched against the offered
   model (nominal or reported parameter count).
2. **Usable for nrojb**: local, known in the catalog, size within
   `ai_ollama_hoechstens_b`. Every model that drops out gets its reason.
3. **One short answer as a test**: the usable models are sorted by size; the
   biggest of them is left out, the smaller and middle ones (at most three)
   get one German question ("explain an open port in one sentence"), and the
   answer time is measured. The smallest model that answered properly wins -
   nrojb needs one sentence, and every extra billion parameters is waiting
   time in front of the user. No answer -> no choice, and the finding says so.

The test is a model call and can be switched off (`ai_ollama_testen`, default
on, timeout `ai_ollama_test_timeout_s`); without it the catalog rank decides.
The calibration question goes out with `think: false` (native API; retried
without the field on servers that do not know it) - measured 20.12.2026 on a
real Ollama: the same question took 20-113 s with the thinking step and 1 s
without it.

**Guard rails, not preferences:**

- Off by default. Enabled per device, with a model name and a key the user
  supplies.
- The key comes from an environment variable; it is never written into the
  config that the web interface serves, never logged, never stored in the
  history database.
- Only called when there are findings, at most once per host and run.
- A failure (timeout, 401, quota) is silent: the tip falls back to the rule
  table. The scan never waits for a model.
- A thinking model can spend the whole `max_tokens` on its reasoning and leave
  the answer empty (measured 20.12.2026: qwen3.5 on a real Ollama returned no
  sentence, only reasoning). For an Ollama endpoint `ai_reasoning_effort: none`
  switches that step off: ten findings on real data came back as one German
  sentence each in 0.7-1.0 s.
- The model may not change the tier or the action. It may not invent steps.
  Its output is labelled "Erklärung (KI)" wherever it appears.

## 9a. The report

The device measures; the report is what leaves the device. It exists for one
reader who is in a hurry: whoever has to close the holes, human or agent.

### Two sources, and they say different things

| Source | Answers | Does not answer |
|---|---|---|
| `history.report()` | what exists in the network, which ports are open, what appeared or disappeared since the last run | whether anything is *dangerous* |
| `findings.hole()` | which product at which version sits in which published range, with tier and action | which port it sits on (until it carries one) |

The report joins them per host. Neither source alone is a report: a port list
without classification is noise, a CVE list without a host is unactionable.

### What the report must not claim

- **An exploit was run.** Nothing was executed. "Would work" means: the detected
  version lies inside the published range. The tier says how sure that is.
- **There are no weak passwords.** Brute force is off by default, so an empty
  credential list means *not tested*, not *none exist*. The report states which
  attack actions were disabled at the time of measurement.
- **The network is clean.** Only ports that answered were examined, at one point
  in time.

### Shape

A directory, packed as `tar.gz` into `data/output/reports/`:

```
bericht.md     the report for a human, readable top to bottom
befunde.json   the same, machine-readable, format number in the file
gegenpole.md   per attack capability the defensive counterpart that was measured
LIESMICH.md    what is in the package and how to read the JSON
```

`befunde.json` is the contract with an agent: format number, timestamp, counts,
one entry per finding (`host`, `port`, `produkt`, `dienst`, `version`, `cve`,
`note`, `stufe`, `grund`, `handlung`, `quelle`), and the counter-poles.

### Counter-poles

To every capability of the upstream attack tool belongs a question this device
answers *without* performing the attack: password login enabled and reachable
(instead of guessing passwords), open shares (instead of copying files),
existing zombie markers (instead of planting them), version inside a published
range (instead of firing an exploit). The list lives in `report.py` and is
printed in the report, so the difference is visible to whoever reads it.

## 9b. Checks that look without touching

The scanner never logs in, never fires an exploit, never writes. Every check is a
handshake, a header or a negotiation - things a browser does on every visit.

| Check | Measures | Does not conclude |
|---|---|---|
| TLS | negotiated version and cipher, certificate expiry, self-signed, SAN | that the service is safe because it speaks TLS 1.3 |
| HTTP | status, `Server`, security headers, whether a password field is served | that a login page is *weak* - only that one exists |
| SMB | signing required, SMB1 accepted, guest login allowed | that shares hold secrets |
| SNMP | answers one read with the default community `public`, sysDescr/sysName | anything about write access or other communities |
| MQTT | anonymous CONNECT accepted, `$SYS/broker/version` value | what else can be read or written by a stranger |
| DNS | recursion from a stranger, DNSSEC validation | that a resolver is trustworthy |

Rules that follow from this:
- A missing header is a finding, not a vulnerability: it is written as *advice*,
  with a lower weight than a confirmed CVE.
- A check that needs credentials belongs in the attack tool, and that is off.
- Every check names what it did **not** examine, so an empty result cannot be read
  as "clean".


### Who calls the checks

A check that nobody runs is a comment. `smbcheck` and `webcheck` existed since
04.12.2026, returned JSON to the console, and appeared nowhere else — no run
across the network, no line in the findings page, none in the report.

`checker.py` is that run: it takes the hosts from the knowledge base and checks
only where the scan has seen the port open. Its result lands in
`data/state/checker.json`, and both the findings page and the report read it
from there. The interval is its own (`pruefer_intervall_minuten`, default 30)
and not tied to idle time - long brute-force runs would starve it, the same
mistake the vulnerability pass already made once.

These results are **not** CVE findings and must not be mixed into them. A
missing security header is a property of the service, not an entry in a
database with a score and a version range. So they get their own section, with
three levels of their own: `high`, `notice`, `ok`.

`ok` is written down on purpose. A run that lists only problems looks like a
quiet network even when nothing was checked.

**Findings from discovery, not only from a check.** The Ollama discovery
(`ollama.py`) keeps its own state (`data/state/ollama.json`). An open Ollama
there is a finding like any other: `findings.py` turns each stored `funde`
entry into a row of the same shape (`ip`, `target`, `check: ollama`,
`severity: notice`, text naming the offered models) and the findings page shows
it next to the checks without CVE. Reading the state only - the page never
scans the network itself. The text says what was measured: the API answers
without a login; it does not claim the owner knows.

### DNS: two questions, and what they do not say

`dnscheck.py` sends two ordinary queries to a resolver the scan has seen on
port 53 — nothing else, no zone transfer, no logins:

- `example.com A`. If an address comes back, the resolver looked it up for us.
  That is its job in a home network. Whether it does the same for the internet
  is **not** measured: from here we are one client, not the world. The finding
  therefore says what the router has to do (block 53 towards the WAN), not that
  the resolver is open to everyone.
- `dnssec-failed.org A` and `sigfail.verteiltesysteme.net A`. Two deliberately
  broken signatures. A resolver that validates answers SERVFAIL on both; one
  that hands out the addresses validates nothing — and then every answer in the
  network can be forged without intercepting a single packet. **One probe is not
  a verdict:** the FRITZ!Box answered one of them with SERVFAIL and the other
  with an address, minutes apart. Only matching results are written down;
  a contradiction is reported as a contradiction.
- `version.bind` (class CHAOS, TXT) — only if the service volunteers it.
- `10.0.0.1.sslip.io`, `127.0.0.1.nip.io` and `169.254.1.1.nip.io`. Public names
  that point into three private ranges — the zones simply translate the address
  in the name, so no one else's infrastructure is touched. A resolver that hands
  these out has no rebinding protection; one that answers empty has.

  **Three probes, because resolvers filter by range, not by "private".** Measured
  on 13.12.2026: the FRITZ!Box blocks its own subnet plus `127.0.0.1` and hands
  out `10/8` and `172.16/12`; the Pi-hole blocks every RFC 1918 net but lets
  `127.0.0.1` through (`rebind-localhost-ok`). A verdict about "rebinding
  protection" without the ranges would be a guess.

A name of our own would be the nicer probe and is the wrong one: a name that
points at a *public* address proves nothing about a resolver's filtering. The
probe only counts if it resolves to a private address.

Two rules, the same as everywhere else here:

- **No answer is no statement.** A `NOERROR` without data (blocklist, filter)
  is not recursion, and silence is not `ok`. Where nothing could be measured the
  field stays `unbekannt` and the finding says so in plain words.
- **Not examined:** reachability from outside, and whether the resolver
  forwards or resolves itself. The rebinding probes also depend on `sslip.io`
  and `nip.io` being resolvable — where a blocklist eats them, the field says
  `unbekannt` rather than `ok`.

**Second opinion from `delv`.** Where the two DNSSEC probes contradict each
other, `delv` (bind9-dnsutils) asks the same resolver and validates the
signatures *itself*, instead of believing the resolver's SERVFAIL or its
address. Measured 19.12.2026: three validating resolvers answer SERVFAIL and
delv reports `resolution failed: failure`; a resolver that hands out the
broken record gets `broken trust chain` / `no valid signature found` from delv.
The tool exits 0 in both cases, so the verdict is read from its words. The
result rides along as `delv` in the measured block and becomes a sentence in
the contradiction finding. A missing `delv` is named in that finding - never
skipped silently.

### SMB: two negotiates, and what they cannot say

Two first packets, both the ones every client sends before any account is in
play, on separate connections:

- **SMB2 negotiate** with the common dialects. The `SecurityMode` field says
  whether the server can sign and whether it requires it: `required`, `possible`,
  `none`. Nothing more is read from it.
- **SMB1 negotiate** with exactly one dialect: `NT LM 0.12`. A server
  answers with that dialect index if it accepts SMBv1, answers `0xFFFF` or an
  error status if it does not. No login, no share, no write.

The verdicts stay apart: no signing is `high` (NTLM relay is the realistic
attack in a home network), signing merely possible is `notice`, a refused
SMBv1 is `ok`, and an accepted SMBv1 is a `notice` - the protocol cannot
negotiate signing and is the transport of WannaCry and other worms, but
reaching a share still needs a session.

**Guest login: a session, so it needs a decision.** Whether anonymous guest
login is accepted cannot be read from a negotiate - it needs a session setup
and a share list request. That is one step past "handshake only", so the owner
allowed it explicitly on 19.12.2026 as a read-only exception: `smbguest.py`
runs `smbclient -N -g -L //<host>` (no password, grepable list) and reads the
exit code and the share lines. Accepted -> `notice` with the share names;
refused -> `ok`; nothing determined (network error, timeout) -> `notice`; a
missing `smbclient` is named in the finding, never skipped.

Since 25.12.2026 the same allowance covers one more guest session: the
interface list for SMB Multichannel (below, CVE-2026-126983). It is started
only when the signing list names AES-128-GMAC alone - the one case where the
answer decides anything. `smbclient` has no command for that query, so
`smbchannel.py` builds the session itself: NTLMSSP with a user name and an
empty password (the server maps it to its guest account), tree connect to
IPC$, one IOCTL. No file is opened, listed or written.

**Not measured, on purpose:** whether a share can actually be read or
written. No file is opened, listed or written - the check stops at the list.
An unanswered SMB1 or guest probe is written as "not determined"; silence is
not `ok`.

### Discovery: mDNS and SSDP

A port scan only finds what a port list happens to contain. A phone asks two
multicast questions for devices that never show up there, and `discover.py`
asks the same two - nothing else:

- **SSDP (UPnP):** one `M-SEARCH` with `ssdp:all` to 239.255.255.250:1900. The
  answers name device and service types and a `SERVER` string.
- **mDNS:** PTR questions for the service enumeration name and a list of common
  service types (`_http`, `_smb`, `_ipp`, `_hap`, `_matter`, `_mqtt`, ...) to
  224.0.0.251:5353, with the unicast-response bit so answers come to the socket.
  PTR, SRV and A records are read and put together: which address announces
  which service, with instance name and port.

The checker asks once per run (`discover_scan`), the same run that checks the
hosts, and the answers become rows of their own (`mdns`, `ssdp`, `notice`).
Measured 20.12.2026 in the home network: 4 SSDP devices (router, repeaters,
NAS) and 14 mDNS services (Matter, printers, SMB, HTTP) - none of the Matter
devices on port 5540 would have appeared in the port scan.

**Not done, on purpose:** no HTTP GET on an SSDP `LOCATION`, no login, no file
access, no browsing. What a device announces is a claim and is written as
"announces" - it is not verified against the device.

### Tools we use — and the ones we refuse

Writing every protocol ourselves was right for SMB: a negotiate is 40 bytes,
and the field we read decides the wording of a finding. It was wrong as a
principle. There are protocols where somebody else has done the work for
fifteen years, and four groups of tools follow from that.

**1. nmap's script set — already on the device, 610 scripts.** Used only in the
`safe` category, never `vuln` or `brute`:

| Script | Covers |
|---|---|
| `smb2-capabilities`, `smb2-security-mode` | SMB1, guest access, signing |
| `ssh2-enum-algos`, `ssh-auth-methods` | SSH hardening (Terrapin, regreSSHion) |
| `dns-recursion`, `dns-zone-transfer` | recursion, open zone transfer |
| `ssl-enum-ciphers` | TLS versions and cipher order |
| `http-security-headers`, `http-methods` | web surfaces beyond our own checks |

The rule: script output is a *measurement*, and its wording is ours. A script
that reports "vulnerable" is quoted, not copied — we do not hand a stranger's
adjective to the user.

On port 22 `nsecheck.py` runs `ssh2-enum-algos` and `ssh-auth-methods`. The
second asks the server which login methods it offers using the `none`
authentication - no password is sent, no account is used. Password
authentication offered is a `notice` (passwords can be guessed without a
footprint); publickey only is `ok`; an answer that never arrived is named as
not checked, never skipped.

For the web surfaces it runs `http-methods` once per host, on the first open
port of the web list (one nmap call keeps the 30-minute checker cheap). The
answer is the list of allowed methods: GET/HEAD/OPTIONS/POST are ordinary and
an `ok`; PUT, DELETE, TRACE or CONNECT stand out as a `notice` (PUT/DELETE can
change content, TRACE echoes headers, CONNECT can act as a proxy); an empty
answer is named as not checked.

On the first open TLS port per host (443, 8443, 9443) it runs
`ssl-enum-ciphers` once, as a second opinion next to our own certificate and
header check: it reads which protocols the server offers and the cipher
strength letter nmap assigns. Old protocols (SSLv2, SSLv3, TLSv1.0, TLSv1.1),
a cipher graded C/D/F or a weak cipher name (RC4, 3DES, DES, NULL, EXPORT,
MD5, anonymous) are a `notice` and are named; otherwise the row is an `ok`
naming the protocols and the least strength. nmap's own wording is not copied
- the grade is a measurement, the sentence is ours.

**SMB signing cross-check.** Our own negotiate (`smbcheck.py`) is the primary
measurement; on top of it `nsecheck` runs nmap's `smb2-security-mode` (safe)
once per reachable SMB host and translates its sentence ("enabled but not
required" -> possible, "enabled and required" -> required, "disabled" -> none)
into the same three values. Equal values confirm (`ok`); a contradiction is a
`notice` that says the two measurements disagree and that neither alone should
be trusted; nmap's own wording is quoted, not adopted.

`smb2-capabilities` (safe) completes the SMB picture: it lists the SMB2+
dialects a server offers and their capabilities (Distributed File System,
Leasing, Multi-credit operations, Encryption). It does not speak about SMBv1
or guest access — those stay with our own probes (`smbcheck.probe_smb1`,
`smbguest`). The checker compares the dialect our negotiate picked with nmap's
list: present -> `ok` naming the capabilities of that dialect (and that
encryption is offered when it is), absent -> `notice` ("the two measurements
disagree").

**SMB signing with AES-GMAC (CVE-2026-126983, December 2026).** The flaw is in
the SMB 3.1.1 protocol: the AES-128-GMAC signing nonce is derived from the
message ID, which resets when a session is bound to an additional connection
via SMB Multichannel while the signing key stays — same key, same nonce,
signatures forgeable. Samba fixed it on 10.12.2026 by removing AES-GMAC;
Microsoft's advisory of 23.12.2026 lists Windows 11 23H2-26H2 and Server 2022 /
2025 as affected and offers mitigations (SMB encryption, remove AES-GMAC from
the signing order, disable Multichannel).

What nrojb measures: `smbcheck.probe_signing_capabilities` sends its own SMB
3.1.1 NEGOTIATE once per reachable SMB host — with the three contexts a client
sends anyway (pre-authentication SHA-512 plus salt, the four AES encryption
ciphers, AES-128-CMAC and AES-128-GMAC) — and reads the answer's negotiate
contexts: SMB2_SIGNING_CAPABILITIES names the signing algorithms the server
offers, SMB2_ENCRYPTION_CAPABILITIES the encryption ciphers it offers.

The verdict comes from us, the list is the measurement:

- a server that negotiates 3.1.1 and offers only AES-128-GMAC is a `notice`,
  naming the CVE, the encryption offer (or that there is none) and the
  mitigations. Encryption being *offered* is not encryption being *required*;
  the text says so;
- AES-128-CMAC among the algorithms is `ok` — the vulnerable GMAC is one of
  two choices, not the only one;
- 3.1.1 without an SMB2_SIGNING_CAPABILITIES context is `ok`: that server
  predates the context and signs with AES-128-CMAC by dialect default;
- below 3.1.1 the context does not exist at all, and the flaw is a 3.1.1
  one; that is `ok` and named;
- no answer, a cut-off context or an SMB error status is a `notice` with the
  reason — not checked is never clean.

Two details measured 24.12.2026 on Samba 4.20.6: the server sends the
encryption context only when the request carries the encryption capability bit
(0x0040), and Samba 4.20.6 offers AES-128-GMAC as its only signing algorithm.
Whether Multichannel is switched on does not show in the negotiate answer -
the capability bit is an offer, and Samba leaves it out with a single
interface (measured 24.12.2026). It shows in the interface list a server
sends for `FSCTL_QUERY_NETWORK_INTERFACE_INFO` (0x001401FC), and `smbchannel.py`
asks for it: only when the signing list named AES-128-GMAC alone, over a guest
session as described above. The list is the measurement; the sentence is ours:

- two or more interfaces -> the condition for the flaw is met, the addresses
  are named;
- one interface -> a second connection over the same NIC (RSS) is still
  possible, the condition is not ruled out;
- the query is refused (`STATUS_NOT_SUPPORTED`, `STATUS_INVALID_DEVICE_REQUEST`,
  `STATUS_FS_DRIVER_REQUIRED`) -> Multichannel is not offered, the flaw cannot
  be triggered over it;
- a refused guest logon (Windows with signing required, a server without a
  guest account) or any other error -> "could not be measured" with the
  reason; an empty list is "not determined", not "no".

The module does not sign. A server that requires signing is named as refused,
not emulated. What the list says is an offer: whether a client then actually
uses Multichannel cannot be seen from outside.

**MQTT without a login** is asked directly, without a tool: `mqttcheck.py`
builds the few MQTT 3.1.1 bytes itself - CONNECT with a clean session and no
credentials, SUBSCRIBE to exactly one `$SYS` topic (`$SYS/broker/version`),
one PUBLISH read, DISCONNECT. No publish, no other topic, no login. CONNACK 0
is a `notice` (with the version value when it arrives), a refusal (CONNACK
1-5, e.g. 5 not authorised) is `ok`; silence is a `notice` that says nothing
was checked. The checker asks it where port 1883 is open.

**2. Small tools for what we cannot measure ourselves** (all in Debian trixie,
arm64). In use: `delv` (`bind9-dnsutils`) validates DNSSEC *itself* instead of
believing a resolver's verdict — what the flapping FRITZ!Box result showed we
need; `smbclient` (already installed) reads the guest login and share list;
`snmpget` (`snmp`/net-snmp-tools) asks port 161 one read with the default
community `public` (sysDescr/sysName) — read only, no walk, no write.
MQTT is asked directly (`mqttcheck.py`, no mosquitto-clients needed).
Still candidates: `ssh-audit` for a second opinion on KEX/MAC/strict-kex;
`arp-scan` for an inventory that does not depend on ICMP. mDNS is asked directly (`discover.py`) —
`avahi-utils` is not needed for it.

**3. Tools that close a gap instead of describing it.** `needrestart -b` says
which services still run old libraries — the exact hole where an update looks
green while the daemon keeps the old code in memory. `debsecan` maps installed
packages to open CVEs from the Debian tracker. `lynis` audits the host itself.
`systemd-analyze security` scores every unit without an install. These belong
to the device, not to the network, and the first two belong into `uuo`.

**4. What we refuse.** `nikto`, `nuclei`, `openvas`/`gvm` and
`nmap --script vuln`. They are active, loud, occasionally crash a service, and
the Zero 2 W has 462 MB of RAM. Section 9b says *look, do not touch*; a scanner
that guesses payloads has left that rule behind.

One consequence, kept honest: a tool we call can be missing. Missing is not
"clean" — the finding says the tool is not installed, the same way a silent
resolver says `unbekannt` instead of `ok`.

## 10. Deliberately not solved here
- **The clock.** The Zero 2 W has no RTC; time has to come from the network.
  That is an install concern.
- **Tailscale.** Remote access belongs outside this repository; the device is
  reached in its own network, and the login is the door.
- **Network namespaces or rate limits.** Bjorn hammers; a real deployment
  needs pacing, but that is a product decision, not a hardware adaptation.

## 10a. What we take from the upstream V2/AI line - and what we build ourselves

The branches `dev` (8 commits) and `ai` (15 more) are a breaking rewrite: 1150
files against our line, and they know nothing of anything built after
December 2026 - no `checker`, no `portstate`, no `paneldetect`, no
`findings`/`report`. Merging them would not add features, it would replace the
program.

They stay a **template**. The ideas are worth having; the architecture is not.

| Idea in `dev`/`ai` | What we do with it |
|---|---|
| `action_scheduler.py`: trigger language (`on_new_port`, `on_service:S`, `on_has_cve`, `on_cred_found`, `on_interval`), queue with priority, cooldown, retry, expiry | **Take the concept.** It is the reaction layer a healer needs. Build it on our data: triggers read `findings` and `checker`, not a second database. |
| Plugin/notifier hooks | **Take the shape.** One place where a result leaves the device (post, MCP, webhook), not five calls scattered around. |
| LLM bridge, MCP server management, agent endpoint | **Partly.** `explain.py` already is the second voice (design §9). What is missing is an endpoint an agent can ask. Build it on `webapp.py`, not on a V2 `web_utils` layer. |
| Loki / Sentinel / HID, RL dashboard, `actions/*` attack set | **Do not take.** Attack tooling (design §0) and a dashboard without data. |
| 23 `db_utils` modules, 28 `web_utils` | **Do not take.** We solved persistence with `netkb.csv` plus the SQLite history, both covered by tests. |

The order follows the rule we set: one branch at a time, finished, merged into
`entwicklung`, then deleted. No second state next to it.

## 10b. The healer proposes - the human decides

A scanner that only reports leaves the work to the reader. A scanner that acts
on its own is an attack tool with good intentions: it changes systems nobody
asked it to touch, at a moment nobody chose. nrojb takes the third way, and
it is a rule, not a preference:

**Every change is proposed first, and the proposal is executable only after a
human has said yes.** Always HITL - human in the loop (decision 12.12.2026).

What a proposal must name before anyone can approve it:

| Field | Why |
|---|---|
| `ziel` | which host, which service - never "the network" |
| `was` | the exact action and its parameters, as it would run. Not "harden SMB" but "set `server signing = mandatory` in `/etc/samba/smb.conf` and reload smbd" |
| `warum` | the evidence: finding, port state, checker result - with the date it was measured |
| `wirkung` | what changes for the user afterwards (who can no longer connect, what breaks) |
| `rueckweg` | how to undo it, and whether that needs a restart or a window |
| `risiko` | what happens if it goes wrong, and on which devices it must not run |

A proposal without those six is not a proposal, it is a wish.

Further rules:

- **The module never executes.** Approving records a decision. Execution is a
  separate step with its own code path and its own tests - and it exists only
  for actions that were written for it.
- **Silence is not consent.** An unanswered proposal expires (default 7 days);
  an approval older than the evidence is worthless.
- **One open proposal per host and problem.** Cooldown after a rejection, so the
  same suggestion does not reappear every scan.
- **Human changes are recorded too.** If the human says "do it differently",
  that text belongs to the decision - the next proposal should learn from it.
- **No proposal for foreign devices.** The scanner may read a router; it does
  not propose changes there. Owned devices only, and even then the human
  decides.

The reaction layer (`reaction.py`) implements the first half: it turns findings,
port states and checker results into proposals with the six fields, keeps them,
and records decisions. It contains no execution path at all.

## 11. Working rules
- **Design first.** Changing something described here means changing this
  document first.
- **Blueprint:** `design.md` (what and why), `roadmap.md` (what is next),
  `changelog.md` (what happened). None of them is a work log.
- **Changelog** per keepachangelog.com, **without an `Unreleased` block** —
  open work lives in the roadmap, not twice.
- **Language follows the original repository: English leads.** `blaupause/*.md`
  is English, the German counterpart sits next to it as `*-de.md`. Same rule as
  the other projects (README.md / README-de.md).
- **A version bump never breaks a running installation.** A release changes
  existing installs through the installer, never through a note.
- **Release cuts are tagged, intermediate states are not.** Internal series
  `v0.1.0-alpha.1`, `-alpha.2`, …; a given commit is only tagged once it has
  run on real hardware. Devices pick the highest `vX.Y.Z` tag with `sort -V`
  (otherwise `v1.9.0` beats `v1.10.0`). Tags are immutable: a mistake gets a
  new patch release, never a moved tag.

