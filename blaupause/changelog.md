# Changelog

All notable changes, in English. There is no German copy of this file; the
blueprint is written in one language.

**Format:** [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) — per
version the sections *Added*, *Changed*, *Deprecated*, *Removed*, *Fixed*,
*Security*, **one line per change**: what changes for the user. No why, no
measurements, no test numbers.

**Deliberate deviation:** there is **no `Unreleased` block.** Work that is not
finished lives in `roadmap.md`. A changelog that carries intentions becomes a
second roadmap and drifts away from the first.

**Versioning:** this project counts on its own, independently of upstream's
`version.txt`; the truth is `VERSION` in the repository root.

## [0.2.0] — 2026-12-20

The rebuild as nrojb: a scanner instead of an attack tool, with its own checks.

### Added

- Non-invasive checks on every host the scan saw: SMB signing, SMBv1 acceptance,
  anonymous guest login (share list only), web security headers and TLS
  certificates, DNS recursion, DNSSEC validation with a `delv` second opinion,
  DNS rebinding per range, SSH algorithms and strict-kex via nmap's safe scripts.
- A findings page per host: confirmed / conditional / unchecked tiers with a
  concrete action for each product, plus the checks without CVE next to them.
- Report (Markdown + JSON + tar.gz) with a counter-pole per attack capability:
  what was measured instead of an attack.
- History in SQLite with a Markdown export: what was open before, what appeared,
  what disappeared.
- Proposals with six fields (target, what, why, effect, way back, risk) that a
  person approves or rejects; nothing is executed.
- Ollama discovery as a finding on the findings page; models are chosen from a
  curated list by one short German test answer and its measured time.
- A checked update path: CI runs tests, ruff, ty, shellcheck and actionlint.
- `VERSION` in the repository root; the installer stamps it as `/etc/nrojb-version`.
- The display shows the address of the web interface in its bottom line.
- The web login password can be changed on the config page (current password
  asked again, stored in `config/local.json`, mode 0600).
- Discovery beyond a port scan: mDNS and SSDP questions name devices the scan
  does not list (Matter, printers, NAS shares, UPnP routers) as rows on the
  findings page.
- The SSH check reads which login methods a server offers (nmap's
  `ssh-auth-methods`, no login) and reports password authentication.
- Web servers report which HTTP methods they allow (nmap's `http-methods`);
  write and echo methods such as PUT, DELETE or TRACE stand out as a notice.
- TLS services report their protocols and cipher list (nmap's
  `ssl-enum-ciphers`); old protocols and weak ciphers stand out as a notice.
- SMB signing is cross-checked with nmap's `smb2-security-mode`; two
  measurements that disagree are reported as a notice.
- SMB dialects and capabilities are listed (nmap's `smb2-capabilities`) and
  cross-checked with the dialect our own negotiate picks.
- SMB 3.1.1 servers report which signing algorithms they offer (AES-128-CMAC,
  AES-128-GMAC) and which SMB encryption ciphers; a server that offers only
  AES-128-GMAC stands out as a notice with the CVE-2026-126983 context.
- SMB Multichannel is measured directly: when a server offers only
  AES-128-GMAC for signing, nrojb asks it for its interface list over a guest
  session and says whether the condition for CVE-2026-126983 is met, refused
  or could not be measured.
- Devices answering SNMP on port 161 with the default community `public` are
  reported, with the sysDescr and sysName they volunteer.
- MQTT brokers that accept anonymous clients are reported (anonymous CONNECT
  and a read of `$SYS/broker/version`, no publish, no login).
- The optional AI sentence works against a real Ollama; thinking models can be
  told to skip their thinking step (`ai_reasoning_effort: none`) so the one
  sentence arrives in about a second.
- The Ollama model choice sorts usable models by size, lets the smaller and
  middle ones answer one German question and picks the smallest that answered.

### Changed

- The project is called nrojb throughout: entry point `nrojb.py`, class `Nrojb`,
  service `nrojb.service`, user and directory `nrojb`, database `nrojb.db`.
- Every check module, its findings and the web interface speak English; finding
  keys are `target`, `check`, `severity`, `measured`.
- The e-paper title is mirrored and reads nrojb.
- Twelve of the inherited offensive actions stay in the tree but off by default.

### Fixed

- DNS measured recursion under the wrong key and never reported it.
- An SMB finding of level "high" produced no proposal (the severity check used
  the old German word).
- The checker counts web findings again and the report prints the real levels.
- The report shows check names in full; the column cut them after twelve
  characters.
- The SMBv1 probe retries once when a server closes the connection empty.

## [0.1.1] — 2026-12-01

First run on real hardware (DietPi, Debian 13). What it turned up.

- The installer pulls `freerdp2-x11`: the RDP actions call `xfreerdp`, which was
  never installed, so every RDP attempt ended in "failed" without saying why.

- The vulnerability pass no longer waits for an idle cycle: it has its own
  interval, so long brute force runs cannot starve it any more.

- The connectors no longer spin while their workers run. A loop polled
  `queue.empty()` without pause and held one core at 100 % for the whole run -
  measured 101 % before, 7 % after on the Pi. The wait now polls the threads
  every 250 ms instead.

- The orchestrator thread no longer dies and restarts every few minutes. The
  main thread used to end right after starting the others; Python then began
  shutting the interpreter down while the threads kept working, and
  `concurrent.futures` refused every new job ("cannot schedule new futures after
  interpreter shutdown"). The main thread now waits for the Bjorn thread.
- With parallelism, each host job gets its own action instance (the actions carry
  a queue and a lockout counter); the copy takes `action_name`, `port` and
  `b_parent_action` from the loaded instance, because those come from the action
  list, not from the class.

- The Ollama search finds servers that the last scan did not: the port probe runs
  over the whole /24 (fast TCP test, then `/api/tags` on whoever answers). Three
  bugs made the first run report "no server" while one was listening on
  `192.0.2.100`: the limit applied to the *scanned range* instead of the
  findings (so only the first eight addresses were tested), the catalogue knew none
  of the newer models, and the size ceiling was hard-coded to 12 instead of read
  from the configuration. With all three fixed it picks `qwen3.6:27b` (rank 96)
  from eighteen offered models, and a `:cloud` entry stays excluded.

### Fixed

- The installer works on Debian 13: dependencies are installed by name, because
  the pinned `Pillow 9.4.0` cannot be built for Python 3.13.
- The display starts on a fresh system: `gpiozero`, `spidev` and `lgpio` come
  from the distribution and the virtual environment can see them.
- `logrotate` and `iproute2` are installed as dependencies; the service log and
  the local address detection need them.
- The web interface starts on Python 3.13: `cgi` was removed from the standard
  library, the upload parser now uses `email`.
- The telnet actions work on Python 3.13 again: `telnetlib` was removed, a
  small compatible client ships with the project.
- The display shows the wireless state: `iwgetid` lives in `/usr/sbin`, which
  the service environment did not include.

- The counters no longer count `.gitkeep`: a fresh device reported one zombie
  and one stolen file before it had scanned anything.
- The display only redraws when the picture actually changes. Every three
  seconds a full refresh ran, which on a three-colour panel is seconds of
  flicker for an identical image.

- Red is back on the panel: the mode letter is drawn on the red plane, and the
  red plane is served as `screen_red.png` so it can be checked.
- The service starts on DietPi: without `nmcli` the Wi-Fi check crashed the
  thread and the web interface never came up.

### Security
- A restored archive can no longer write outside the target directory: upload
  names are reduced to the bare file name and archive members are checked
  before extraction.

## [0.1.0] — 2026-11-30

First version that runs on the Pi Zero 2 W with a three-colour panel.
Untagged until it has run on real hardware.

- A findings page (`/findings.html`) shows every host with tier, CVE, score and
  the action, and offers one button to pull the NVD ranges - no hidden network
  traffic on page load.
- Product and version now come from the CPE line when the banner lies: "Werkzeug
  httpd 3.1.8 (Python 3.13.5)" is judged as CPython 3.13.5, not as 3.1.
- A truncated version ("4") is no longer compared as if it were 4.0.0: it is
  unknown, not "confirmed", when the range boundary falls inside 4.x.

- Every steal action refuses files inside a `data_stolen` folder, not just SSH.
  SMB, FTP, RDP and Telnet matched any configured file name and would copy
  Bjorn's own loot again - one level deeper on every run.
- The first automated test: `tests/test_selbstschutz.py` runs the real filters
  against a real directory tree and a stubbed SMB connection. A fifth check stage
  (`tests`) runs it locally and in CI; without the guard it turns red, verified.

- Login attempts are paced: four threads instead of forty, 250 ms between
  attempts, and a 300 s pause after 20 rejected attempts - per target. Against
  real hardware, forty threads with no delay is how accounts get locked.
- Two tests guard it: `test_takt.py` checks the behaviour (pauses, lockout,
  reset on success, bad values falling back to defaults), `test_takt_verdrahtung.py`
  checks that no connector falls back to a fixed 40.

- The orchestrator's wiring has a test: `tests/test_orchestrator.py` drives the
  real `neue_aktion`, `host_aktion` and `process_alive_ips` with a substituted
  environment. It catches all three failures found while building parallelism -
  missing action attributes, row dicts as pool keys, and a crashing host taking
  the run down. Counter-proof done: each of the first two turns the test red.

- Optional AI layer, off by default: `explain.py` asks a model for one sentence
  about a finding. Two code paths only - OpenAI-compatible (`/chat/completions`)
  and Anthropic-compatible (`/messages`) - covering OpenAI, DeepSeek, OpenRouter,
  LM Studio and any Ollama in the network. The action still comes from
  `advice.json`; the model may explain it, never change it.
  The key is not in the config: `ai_key_env` names the environment variable.
  Missing key, missing model or a failed call give "no explanation" with a reason,
  never an error. The findings page has a "Begründung holen" button per product.

- Update check: `/update` reports how far the device is behind
  `origin/<branch>` and whether the working tree is dirty - both numbers, because
  a dirty tree would make any pull fail. Measured, never applied; cached for
  `update_check_hours`.
- Ollama discovery: `/ollama/suchen` reads `/api/tags` from the hosts Bjorn has
  seen and picks the best model from a curated catalogue
  (`ollama-modelle.json`). Cloud and remote models are excluded by name and by the
  `remote_host` field; unknown models only with an explicit switch; a size ceiling
  keeps the choice fast. A found server is reported, and used only if
  `ai_ollama_auto` is on - one sentence, at most 20 calls an hour, every call
  logged.

- Report generator (`report.py`): joins the two sources that already existed -
  `history.report()` (what is in the network, what changed) and `findings.hole()`
  (tier and action) - into a directory with `bericht.md`, `befunde.json`,
  `gegenpole.md` and `LIESMICH.md`, packed as tar.gz into `data/output/reports/`.
  It says what was *not* checked: with brute force off, an empty credential list
  means "not tested", not "none exist".
- Prompt injection is handled in the format: every field carries its `herkunft`
  (`geraet`, `katalog`, `nvd`, `urteil`, `scan`); device-supplied text (banner,
  hostname, certificate) is stripped of control characters, cut to length and
  marked as data, so a hostname cannot talk to the agent reading the report.

- SMB check (`smbcheck.py`): one SMB2 NEGOTIATE, no session, no login. It reports
  whether the server requires signing, merely allows it, or cannot do it at all.
  Negotiating 3.1.1 without contexts makes a correct server answer
  STATUS_INVALID_PARAMETER - learned on the device, fixed by offering up to 3.0.2.
  First result: the NAS (192.0.2.86) negotiates 3.0.2 with signing merely
  enabled, so NTLM relay stays possible.

### Added

- Support for the three-colour panel `epd2in13b_V4`; vulnerabilities,
  credentials and zombies are drawn in red.
- The device's own IP addresses are put on the scan blacklist at startup.
- `blaupause/` with design, roadmap and changelog.

### Added

- Zombies are recorded: a host with working SSH credentials gets a marker and
  one record file, so the counter on the display shows something real.

- The minimum time between two frames is adjustable in the web interface: a
  slider from one minute to one day, seven presets (5 min to 24 h) and a free
  entry in days, hours and minutes. All three write the same value.

- `tools/fetch-wordlists.sh` fetches public lists (SecLists) as test data and
  caps the working file, because the brute force has no limit of its own.

- Each service start pulls a random block from the wordlists (200 passwords,
  20 usernames by default). The rest waits in a queue, so over several runs
  every entry is tried once, without a single run taking hours.

- The vulnerability scan runs by default, and it re-checks the ports right
  before the check instead of trusting a scan that may be hours old.

- Vulnerability output is filtered: real CVEs only, highest score per CVE, the
  top five by severity, nothing below 4.0. vulners returned 64 lines for one
  host, including a placeholder id and entries scored 0.0.

- The device now has a memory: every run is written to `data/state/bjorn.db`
  (SQLite, WAL) and to `data/state/history.md`, and `/history` serves it as JSON.
  Hosts, ports, CVEs, credentials and zombies carry first and last sighting.

- A "history" page shows what the device remembers: last run, host count, open
  ports, vulnerabilities and credentials, per host first and last sighting,
  ports opened or closed since the previous run, and the heaviest CVEs.

- Changes are counted in both directions now: a host that stops answering and a
  port that closes are changes too. Vanished hosts are marked, not deleted, and
  the page shows them as "not seen again".

- Findings are classified instead of counted: `advisor.py` and `advice.json`
  sort a database hit into unverified or conditional, name the requirement and
  the action. A Windows-only CVE on a Linux service is dropped instead of shown.

- Findings carry a verdict from the NVD: the affected version ranges are fetched
  once per CVE and cached, and a version outside the range is dropped. On the
  Pi-hole two of three findings vanished that way after the FTL update.

- The NVD is asked once per **product**, not once per CVE: one request returns
  every CVE of that product with its version ranges (dnsmasq: 39 CVEs in 40 kB).
  The index is kept for a week, so a second scan needs no network at all.

- The speech bubble carries the top recommendation instead of a film quote when
  findings are open, and a new tip bypasses the redraw throttle once - a message
  is not cosmetic. Verified on the panel: "SMBv1 aus, smbd 4.6.12+".
- The web server keeps port 8000 across restarts. Without allow_reuse_address the
  old socket sat in TIME_WAIT and the interface silently moved to 8001.

- A finished vulnerability scan triggers the NVD comparison by itself (one
  request per product, background, a week cached), so "unchecked" disappears
  without anyone clicking.

- Two to three hosts are worked at the same time (`parallel_hosts`, default 3).
  A lockout or pacing pause on one target no longer stops the whole run. Each
  host job gets its own action instance, because the actions carry a queue and a
  lockout counter; file writes go through one lock.
  Measured ceiling (tools/messung_real.py, real SSH handshakes on the Pi): one
  job 11.4 attempts/s at 19 % CPU, four jobs 56.8/s at 94 %, six jobs 52.9/s at
  92 %. The limit is the GIL, not the cores: a single process does not get past
  about 57 attempts/s, so four jobs already claim a full core and more do nothing.

### Changed

- The web interface asks for a user name and password.
- Each frame is drawn once instead of twice.
- `shared.py` no longer creates the display binding twice.

### Fixed

- The device no longer attacks itself and no longer steals its own loot.
- Stolen files are no longer copied into ever deeper loot folders.
- The display recognises the three-colour panel and no longer crashes at start
  on missing display values.

### Security

- Without a configured password the web interface refuses every request
  instead of answering everybody.
- Over HTTP only files below `web/` are reachable; loot, credentials,
  configuration and source code are not.
