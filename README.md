# nrojb — a private vulnerability scanner for your own network

**nrojb** is the continuation of the Bjorn fork, grown into its own project. The
name is the reverse of the ancestor it started from; the ancestry is named
honestly in the acknowledgements at the end of this file.

> ## This is not an attack tool.
>
> Upstream **Bjorn** (by [infinition](https://github.com/infinition/Bjorn)) was
> built as an **offensive** security tool: it guesses passwords, copies files off
> machines and leaves "zombies" behind. nrojb is the opposite — a **private
> vulnerability and secops scanner for your own network**. It finds what is weak,
> explains what it means, and tells the owner what to do about it. It does not
> exploit anything.
>
> **The difference is in the code, not only in this text:**
>
> - Brute force, file theft and zombification — thirteen of eighteen inherited
>   actions — are **off by default** (`attack_actions_enabled: false`). Turning
>   them on is a deliberate edit, and the log says so at every start.
> - What runs instead: host inventory, service and version detection, the
>   vulnerability scan, the non-invasive checks (SMB signing, TLS, web headers,
>   DNS recursion/DNSSEC/rebinding, SSH algorithms), classification of every
>   finding (confirmed / conditional / unchecked) and a concrete recommendation
>   per product.
> - Every recommendation comes from a reviewable table (`advice.json`), never from
>   a model. An optional model may add one explanatory sentence; it cannot change
>   a tier or an action.
> - Findings stay local: own database, own web interface with login, no cloud.
>
> The goal is to make the network of its owner measurable and repairable — not to
> break into someone else's.

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=fff)
![Status](https://img.shields.io/badge/Status-Development-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

<p align="center">
  <img src="https://github.com/user-attachments/assets/c5eb4cc1-0c3d-497d-9422-1614651a84ab" alt="nrojb display" width="150">
  <img src="https://github.com/user-attachments/assets/1b490f07-f28e-4418-8d41-14f1492890c6" alt="nrojb case" width="150">
</p>

nrojb is an autonomous network scanner with a vulnerability assessment, designed
to run on a Raspberry Pi with a 2.13-inch e-Paper HAT. Everything in this
repository — documentation, comments, identifiers, log and finding texts — is
English, one language, no exceptions.

The design is in [`blaupause/design.md`](blaupause/design.md), what is planned in
[`blaupause/roadmap.md`](blaupause/roadmap.md), what changed in
[`blaupause/changelog.md`](blaupause/changelog.md). Read the design before the
code: it says what this project is *not*, and every rule in it was paid for.

## What it does

- **Inventory**: which hosts are alive, which ports are open, which service and
  version answers — written into a knowledge base that remembers what was open
  before and reports what changed.
- **Vulnerability assessment**: an nmap vulnerability pass, classified into
  *confirmed*, *conditional* and *unchecked*. "Conditional" and "unchecked" are
  first-class results; an empty list is not the same as a clean network.
- **Non-invasive checks** (`checker.py`, every 30 minutes): SMB signing, SMBv1
  acceptance, anonymous guest login (share list only, allowed by the owner),
  TLS versions, certificates and cipher lists (nmap's `ssl-enum-ciphers`), web
  security headers, DNS recursion / DNSSEC
  with a `delv` second opinion / rebinding per range, SSH algorithm lists,
  strict-kex and login methods, HTTP methods, SNMP with the default community,
  anonymous MQTT access. Everything is a handshake, a header or a negotiation —
  no credential login, no payload, no write.
- **Discovery beyond the port scan**: mDNS and SSDP questions name devices and
  services the scan does not list (Matter, printers, NAS shares, UPnP routers).
- **An open Ollama** is reported as a finding; a model can add one explanatory
  sentence per finding (off by default), never a tier or an action.
- **Report and web interface**: a report with counter-poles (what was measured
  *instead of* an attack), a findings page with login, and a small e-Paper
  display for the case.

## Requirements

A Raspberry Pi (a Zero 2 W is what this was built on), Debian-based, `nmap`,
Python 3.13 and the packages in `requirements.txt`. The checks use `nmap`'s
`safe` script category and, where present, small CLI tools (`delv` for the
DNSSEC second opinion, `smbclient` for the guest login, `snmpget` for the
default-community SNMP read); a missing tool is reported as a finding, never
skipped silently.

## Where this comes from

nrojb began as a fork of Bjorn and was rebuilt from it: the offensive actions are
off by default, the finding pipeline, the checks and the reporting layer were
written for this project. Bjorn's MIT licence and its authors are credited in
[`LICENSE`](LICENSE) and below; nothing here would exist without that work.

Bjorn — the project this one grew out of — was written by
[infinition](https://github.com/infinition) and its contributors, under the MIT
licence. The network scanner, the action modules, the display handling and the
web interface started there. We keep those files' copyright notices in place and
say thank you: a scanner that reports what it measured instead of guessing is a
different project, not a different author.

If you want the offensive original, get it where it lives:
[github.com/infinition/Bjorn](https://github.com/infinition/Bjorn).
