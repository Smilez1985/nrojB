"""history.py - Das Gedaechtnis von Bjorn.

Bisher ueberschrieb jeder Scan die netkb.csv: kein erster Sichtungspunkt, kein
letzter, kein Vergleich. "Neu" hiess "noch nicht in der Datei".

Hier landet jeder Durchlauf in einer SQLite-Datenbank (data/state/bjorn.db,
WAL-Modus, weil ein Pi ohne USV im Stromausfall schreibt). Daneben entsteht eine
Markdown-Ausgabe fuer Menschen und Sicherungen - nicht als Wahrheit, sondern als
das, was auch ohne dieses Werkzeug lesbar bleibt.

Bewusst NICHT in /var/log: DietPi legt das ins RAM.
"""

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime

from logger import Logger

logger = Logger(name="history.py", level=logging.INFO)

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id        INTEGER PRIMARY KEY,
    started   TEXT NOT NULL,
    finished  TEXT,
    hosts     INTEGER DEFAULT 0,
    ports     INTEGER DEFAULT 0,
    changed   INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hosts (
    mac        TEXT,
    ip         TEXT NOT NULL,
    hostname   TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    alive      INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (mac, ip)
);
CREATE TABLE IF NOT EXISTS host_ports (
    run_id INTEGER NOT NULL,
    ip     TEXT NOT NULL,
    port   TEXT NOT NULL,
    PRIMARY KEY (run_id, ip, port)
);
CREATE TABLE IF NOT EXISTS vulns (
    ip         TEXT NOT NULL,
    cve        TEXT NOT NULL,
    score      REAL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (ip, cve)
);
CREATE TABLE IF NOT EXISTS creds (
    ip       TEXT NOT NULL,
    service  TEXT NOT NULL,
    user     TEXT NOT NULL,
    password TEXT,
    found_at TEXT NOT NULL,
    PRIMARY KEY (ip, service, user)
);
CREATE TABLE IF NOT EXISTS zombies (
    ip          TEXT PRIMARY KEY,
    user        TEXT,
    marker      TEXT,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_host_ports_ip ON host_ports(ip);
CREATE INDEX IF NOT EXISTS idx_vulns_ip ON vulns(ip);
"""


class History:
    """Schreibt jeden Durchlauf fort und sagt, was sich geaendert hat."""

    def __init__(self, shared_data):
        self.shared_data = shared_data
        self.state_dir = os.path.join(shared_data.datadir, "state")
        os.makedirs(self.state_dir, exist_ok=True)
        self.db_path = os.path.join(self.state_dir, "bjorn.db")
        self.md_path = os.path.join(self.state_dir, "history.md")
        self.keep_runs = int(shared_data.config.get("history_keep_runs", 500) or 500)
        self._local = threading.local()
        self.conn  # legt Datei und Schema an
        self._spalte_alive_nachziehen()
        logger.info(f"Gedaechtnis bereit: {self.db_path}")

    def _spalte_alive_nachziehen(self):
        """Bestehende Datenbanken kennen 'alive' noch nicht (Stand 01.12.)."""
        spalten = {r[1] for r in self.conn.execute("PRAGMA table_info(hosts)")}
        if "alive" not in spalten:
            self.conn.execute("ALTER TABLE hosts ADD COLUMN alive INTEGER NOT NULL DEFAULT 1")
            self.conn.commit()
            logger.info("Spalte hosts.alive ergaenzt")

    @property
    def conn(self):
        """Eine Verbindung je Thread.

        SQLite-Objekte duerfen nur in dem Thread benutzt werden, in dem sie
        entstanden sind. Der Orchestrator laeuft in einem eigenen Thread, also
        bekommt er seine eigene Verbindung statt der aus __init__.
        """
        verbindung = getattr(self._local, "conn", None)
        if verbindung is None:
            verbindung = sqlite3.connect(self.db_path, timeout=10)
            verbindung.execute("PRAGMA journal_mode=WAL")
            verbindung.execute("PRAGMA synchronous=NORMAL")
            verbindung.executescript(SCHEMA)
            verbindung.commit()
            self._local.conn = verbindung
        return verbindung

    # -- Hilfen ---------------------------------------------------------
    @staticmethod
    def _now():
        return datetime.now().isoformat(timespec="seconds")

    def _creds_from_csv(self, ip):
        """Zugangsdaten aus den crackedpwd-Dateien fuer einen Host."""
        treffer = []
        basis = self.shared_data.crackedpwddir
        for dienst in ("ssh", "ftp", "rdp", "smb", "sql", "telnet"):
            pfad = os.path.join(basis, f"{dienst}.csv")
            if not os.path.exists(pfad):
                continue
            try:
                import csv
                with open(pfad, newline="") as fh:
                    for row in csv.DictReader(fh):
                        if (row.get("IP Address") or "").strip() != ip:
                            continue
                        user = (row.get("User") or "").strip()
                        if user:
                            treffer.append((dienst, user, (row.get("Password") or "").strip()))
            except Exception as exc:
                logger.error(f"Zugangsdaten fuer {ip} aus {pfad}: {exc}")
        return treffer

    def _vulns_from_summary(self, ip):
        pfad = os.path.join(self.shared_data.vulnerabilities_dir, "vulnerability_summary.csv")
        if not os.path.exists(pfad):
            return []
        import csv
        ergebnis = []
        try:
            with open(pfad, newline="") as fh:
                for row in csv.DictReader(fh):
                    if (row.get("IP") or "").strip() != ip:
                        continue
                    for teil in (row.get("Vulnerabilities") or "").split(";"):
                        teil = teil.strip()
                        if "CVE-" not in teil:
                            continue
                        kennung = teil.split()[0]
                        score = None
                        if "(" in teil and ")" in teil:
                            try:
                                score = float(teil.split("(")[1].split(")")[0])
                            except ValueError:
                                score = None
                        ergebnis.append((kennung, score))
        except Exception as exc:
            logger.error(f"Schwachstellen fuer {ip}: {exc}")
        return ergebnis

    def _alive_pflegen(self, gesehen, jetzt):
        """alive-Marke und last_seen nachziehen - auch ohne neuen Lauf.

        Das Schreiben eines Laufs ist an eine geaenderte Netzsicht gebunden.
        Wer verschwunden ist, muss aber auch dann markiert werden, wenn sich
        sonst nichts bewegt hat: ein Host, der nicht mehr antwortet, ist die
        Aenderung.
        """
        cur = self.conn.cursor()
        for mac, ip in cur.execute("SELECT mac, ip FROM hosts").fetchall():
            if ip in gesehen:
                cur.execute("UPDATE hosts SET alive=1, last_seen=? WHERE mac=? AND ip=?", (jetzt, mac, ip))
            else:
                cur.execute("UPDATE hosts SET alive=0 WHERE mac=? AND ip=? AND alive<>0", (mac, ip))
        self.conn.commit()

    # -- Ein Durchlauf --------------------------------------------------
    def record(self, rows):
        """Einen Durchlauf fortschreiben, wenn sich etwas geaendert hat.

        Gibt zurueck, was neu ist: dict mit hosts/ports/vulns/creds (Listen).
        """
        jetzt = self._now()
        lebend = [r for r in rows if str(r.get("Alive")) == "1"]

        # Aenderungssignatur: nur schreiben, wenn sich Hosts oder Ports bewegt haben
        signatur = tuple(sorted((r["IPs"], r.get("Ports") or "") for r in lebend))
        letzte = self.conn.execute(
            "SELECT id FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1"
        ).fetchone()
        gesehen_vorab = {r["IPs"] for r in lebend}
        if letzte:
            alt = tuple(sorted(
                (ip, port) for ip, port in self.conn.execute(
                    "SELECT ip, GROUP_CONCAT(port, ';') FROM "
                    "(SELECT ip, port FROM host_ports WHERE run_id=? ORDER BY ip, port) GROUP BY ip",
                    (letzte[0],)).fetchall()
            ))
            alt_norm = tuple(sorted((ip, (ports or "").replace(",", ";")) for ip, ports in alt))
            if alt_norm == signatur:
                self._alive_pflegen(gesehen_vorab, jetzt)
                return None

        neu = {"hosts": [], "ports": [], "vulns": [], "creds": [],
               "gone_hosts": [], "gone_ports": []}
        gesehen = set()
        cur = self.conn.cursor()
        cur.execute("INSERT INTO runs(started) VALUES (?)", (jetzt,))
        run_id = cur.lastrowid

        for row in lebend:
            ip = row["IPs"]
            gesehen.add(ip)
            mac = row.get("MAC Address") or ""
            hostname = row.get("Hostnames") or ""
            ports = [p for p in (row.get("Ports") or "").split(";") if p]

            cur.execute("SELECT 1 FROM hosts WHERE mac=? AND ip=?", (mac, ip))
            if cur.fetchone() is None:
                cur.execute("INSERT INTO hosts(mac, ip, hostname, first_seen, last_seen, alive) "
                            "VALUES (?,?,?,?,?,1)", (mac, ip, hostname, jetzt, jetzt))
                neu["hosts"].append(f"{ip} {hostname}".strip())
            else:
                cur.execute("UPDATE hosts SET last_seen=?, alive=1, "
                            "hostname=COALESCE(NULLIF(?,''),hostname) WHERE mac=? AND ip=?",
                            (jetzt, hostname, mac, ip))

            vorher = {p for (p,) in cur.execute(
                "SELECT port FROM host_ports WHERE run_id=? AND ip=?", (letzte[0], ip)).fetchall()} if letzte else set()
            for port in sorted(vorher - set(ports)):
                neu["gone_ports"].append(f"{ip}:{port}")
            for port in ports:
                cur.execute("INSERT OR IGNORE INTO host_ports(run_id, ip, port) VALUES (?,?,?)", (run_id, ip, port))
                if letzte and port not in vorher:
                    neu["ports"].append(f"{ip}:{port}")

            for cve, score in self._vulns_from_summary(ip):
                cur.execute("SELECT 1 FROM vulns WHERE ip=? AND cve=?", (ip, cve))
                if cur.fetchone() is None:
                    cur.execute("INSERT INTO vulns(ip, cve, score, first_seen, last_seen) VALUES (?,?,?,?,?)",
                                (ip, cve, score, jetzt, jetzt))
                    neu["vulns"].append(f"{ip} {cve}" + (f" ({score})" if score is not None else ""))
                else:
                    cur.execute("UPDATE vulns SET last_seen=?, score=COALESCE(?,score) WHERE ip=? AND cve=?",
                                (jetzt, score, ip, cve))

            for dienst, user, password in self._creds_from_csv(ip):
                cur.execute("SELECT 1 FROM creds WHERE ip=? AND service=? AND user=?", (ip, dienst, user))
                if cur.fetchone() is None:
                    cur.execute("INSERT INTO creds(ip, service, user, password, found_at) VALUES (?,?,?,?,?)",
                                (ip, dienst, user, password, jetzt))
                    neu["creds"].append(f"{ip} {dienst} {user}")

        # Wer war beim letzten Mal lebendig und ist jetzt weg? Nicht loeschen,
        # nur markieren - die Frage "wann war er weg" ist der Zweck des Speichers.
        for (ip,) in cur.execute("SELECT ip FROM hosts WHERE alive=1").fetchall():
            if ip not in gesehen:
                neu["gone_hosts"].append(ip)
        self._alive_pflegen(gesehen, jetzt)

        zombies_dir = self.shared_data.zombiesdir
        if os.path.isdir(zombies_dir):
            for name in os.listdir(zombies_dir):
                if name.startswith(".") or not name.endswith(".json"):
                    continue
                pfad = os.path.join(zombies_dir, name)
                try:
                    daten = json.load(open(pfad))
                except Exception:
                    continue
                cur.execute("INSERT OR REPLACE INTO zombies(ip, user, marker, recorded_at) VALUES (?,?,?,?)",
                            (daten.get("ip"), daten.get("user"), daten.get("marker"),
                             daten.get("recorded") or jetzt))

        anzahl = sum(len(v) for v in neu.values())
        cur.execute("UPDATE runs SET finished=?, hosts=?, ports=?, changed=? WHERE id=?",
                    (jetzt, len(lebend), sum(len((r.get('Ports') or '').split(';')) for r in lebend), anzahl, run_id))
        self.conn.commit()
        self.prune()
        self.export_markdown(neu)
        return neu if anzahl else None

    def prune(self):
        self.conn.execute(
            "DELETE FROM host_ports WHERE run_id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)",
            (self.keep_runs,))
        self.conn.execute(
            "DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)", (self.keep_runs,))
        self.conn.commit()

    # -- Ausgabe --------------------------------------------------------
    def export_markdown(self, neu=None):
        """Menschenlesbare Ausgabe. Wird neu geschrieben, nie angehaengt."""
        cur = self.conn.cursor()
        laeufe = cur.execute(
            "SELECT id, started, finished, hosts, ports, changed FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        zeilen = ["# Bjorn — Verlauf", "",
                  f"Stand: {self._now()}", ""]
        if laeufe:
            zeilen += [f"Letzter Durchlauf: {laeufe[1]} (Nr. {laeufe[0]}) — "
                       f"{laeufe[3]} Hosts, {laeufe[4]} Ports, {laeufe[5]} Änderungen", ""]
        if neu:
            for schluessel, titel in (("hosts", "Neue Hosts"), ("ports", "Neu offene Ports"),
                                      ("creds", "Neue Zugangsdaten"), ("vulns", "Neue Schwachstellen"),
                                      ("gone_hosts", "Verschwundene Hosts"),
                                      ("gone_ports", "Geschlossene Ports")):
                if neu.get(schluessel):
                    zeilen += [f"## {titel}", ""] + [f"- {x}" for x in neu[schluessel]] + [""]

        zeilen += ["## Hosts", "", "| IP | Hostname | zuerst gesehen | zuletzt gesehen | Ports |",
                   "|---|---|---|---|---|"]
        for ip, hostname, first, last in cur.execute(
                "SELECT ip, COALESCE(hostname,''), first_seen, last_seen FROM hosts ORDER BY ip").fetchall():
            ports = ",".join(p for (p,) in cur.execute(
                "SELECT port FROM host_ports WHERE ip=? AND run_id=(SELECT MAX(id) FROM runs) ORDER BY port",
                (ip,)).fetchall())
            zeilen.append(f"| {ip} | {hostname} | {first} | {last} | {ports} |")
        zeilen.append("")

        zeilen += ["## Schwachstellen", "", "| IP | CVE | Score | zuerst |", "|---|---|---|---|"]
        for ip, cve, score, first in cur.execute(
                "SELECT ip, cve, COALESCE(score,0), first_seen FROM vulns ORDER BY score DESC, ip").fetchall():
            zeilen.append(f"| {ip} | {cve} | {score} | {first} |")
        zeilen.append("")

        mit_tmp = self.md_path + ".tmp"
        with open(mit_tmp, "w", encoding="utf-8") as fh:
            fh.write("\n".join(zeilen) + "\n")
        os.replace(mit_tmp, self.md_path)

    def report(self):
        """Kurzbericht als dict — fuer die Seite 'Verlauf'.

        Je Host: Sichtungspunkte, offene Ports, was gegenueber dem Lauf davor
        neu oder weg ist, die schwersten CVEs und gefundene Zugangsdaten.
        """
        cur = self.conn.cursor()
        lauf = cur.execute(
            "SELECT id, started, finished, hosts, ports, changed FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        vorher_id = None
        if lauf:
            zeile = cur.execute("SELECT id FROM runs WHERE id < ? ORDER BY id DESC LIMIT 1", (lauf[0],)).fetchone()
            vorher_id = zeile[0] if zeile else None

        def ports_von(run_id, ip):
            if run_id is None:
                return set()
            return {p for (p,) in cur.execute(
                "SELECT port FROM host_ports WHERE run_id=? AND ip=?", (run_id, ip)).fetchall()}

        # Wann war jeder Port zuletzt offen? Ohne Datum ist "445 ist weg" keine
        # Aussage ueber eine Massnahme -- mit Datum schon: "seit dem 3.12. zu,
        # nachdem ich SMB abgeschaltet habe".
        zuletzt_offen = {}
        for ip, port, wann in cur.execute(
                "SELECT p.ip, p.port, MAX(r.started) FROM host_ports p "
                "JOIN runs r ON r.id = p.run_id GROUP BY p.ip, p.port").fetchall():
            zuletzt_offen[(ip, port)] = wann

        hosts = []
        for ip, hostname, mac, first, last, alive in cur.execute(
                "SELECT ip, COALESCE(hostname,''), COALESCE(mac,''), first_seen, last_seen, alive "
                "FROM hosts ORDER BY alive DESC, ip").fetchall():
            jetzt = ports_von(lauf[0] if lauf else None, ip)
            davor = ports_von(vorher_id, ip)
            cves = [{"cve": cve, "score": score} for cve, score in cur.execute(
                "SELECT cve, COALESCE(score,0) FROM vulns WHERE ip=? ORDER BY COALESCE(score,0) DESC LIMIT 5",
                (ip,)).fetchall()]
            creds = [{"service": dienst, "user": user} for dienst, user in cur.execute(
                "SELECT service, user FROM creds WHERE ip=?", (ip,)).fetchall()]
            zombies = cur.execute("SELECT COUNT(*) FROM zombies WHERE ip=?", (ip,)).fetchone()[0]
            hosts.append({
                "ip": ip, "hostname": hostname, "mac": mac,
                "first_seen": first, "last_seen": last, "alive": bool(alive),
                "ports": sorted(jetzt, key=lambda x: int(x) if x.isdigit() else 0),
                "new_ports": sorted(jetzt - davor, key=lambda x: int(x) if x.isdigit() else 0),
                "gone_ports": sorted(davor - jetzt, key=lambda x: int(x) if x.isdigit() else 0),
                "gone_datiert": [
                    {"port": p, "zuletzt_offen": zuletzt_offen.get((ip, p))}
                    for p in sorted(davor - jetzt, key=lambda x: int(x) if x.isdigit() else 0)],
                "vulns": cves, "creds": creds, "zombie": bool(zombies),
            })

        return {
            "run": {"id": lauf[0], "started": lauf[1], "finished": lauf[2],
                    "hosts": lauf[3], "ports": lauf[4], "changes": lauf[5]} if lauf else None,
            "previous_run": vorher_id,
            "summary": {
                "hosts": len(hosts),
                "ports": sum(len(h["ports"]) for h in hosts),
                "gone": cur.execute("SELECT COUNT(*) FROM hosts WHERE alive=0").fetchone()[0],
                "vulns": cur.execute("SELECT COUNT(*) FROM vulns").fetchone()[0],
                "creds": cur.execute("SELECT COUNT(*) FROM creds").fetchone()[0],
                "zombies": cur.execute("SELECT COUNT(*) FROM zombies").fetchone()[0],
            },
            "hosts": hosts,
        }
