# orchestrator.py
# Description:
# This file, orchestrator.py, is the heuristic Bjorn brain, and it is responsible for coordinating and executing various network scanning and offensive security actions 
# It manages the loading and execution of actions, handles retries for failed and successful actions, 
# and updates the status of the orchestrator.
#
# Key functionalities include:
# - Initializing and loading actions from a configuration file, including network and vulnerability scanners.
# - Managing the execution of actions on network targets, checking for open ports and handling retries based on success or failure.
# - Coordinating the execution of parent and child actions, ensuring actions are executed in a logical order.
# - Running the orchestrator cycle to continuously check for and execute actions on available network targets.
# - Handling and updating the status of the orchestrator, including scanning for new targets and performing vulnerability scans.
# - Implementing threading to manage concurrent execution of actions with a semaphore to limit active threads.
# - Logging events and errors to ensure maintainability and ease of debugging.
# - Handling graceful degradation by managing retries and idle states when no new targets are found.

import json
import importlib
import time
import logging
import sys
import threading
from datetime import datetime, timedelta
from history import History
from init_shared import shared_data
from parallel import HostPool
from logger import Logger

logger = Logger(name="orchestrator.py", level=logging.DEBUG)

# Aktionen aus dem Angriffswerkzeug des Originals. Dieses Projekt ist ein
# Admin-Werkzeug: es findet Schwachstellen im EIGENEN Netz und meldet sie. Passwort
# raten, Dateien stehlen und Rechner zu Zombies machen laufen deshalb nur, wenn
# jemand sie ausdruecklich einschaltet (attack_actions_enabled).
ANGRIFFS_AKTIONEN = {
    "SMBBruteforce", "FTPBruteforce", "TelnetBruteforce", "SQLBruteforce",
    "SSHBruteforce", "RDPBruteforce",
    "StealFilesSMB", "StealFilesFTP", "StealFilesTelnet", "StealFilesSSH",
    "StealFilesRDP", "StealDataSQL",
    "ZombifySSH",
}


def angriff_erlaubt(konfiguration):
    """Der Schalter. Fehlt er, ist er aus - und ein Text wie "false" ist auch aus.

    Eine handgeschriebene Konfiguration enthaelt schnell `"false"` als Zeichenkette;
    die waere in Python wahr und wuerde das Angriffswerkzeug einschalten. Erlaubt
    ist nur, was eindeutig zustimmt.
    """
    wert = (konfiguration or {}).get("attack_actions_enabled", False)
    if isinstance(wert, bool):
        return wert
    if isinstance(wert, (int, float)):
        return wert == 1
    if isinstance(wert, str):
        return wert.strip().lower() in ("true", "ja", "yes", "on", "1")
    return False


def filtere_aktionen(eintraege, angriff_erlaubt=False):
    """(erlaubte, uebersprungene) aus der Aktionsliste.

    Reine Funktion, damit die Entscheidung pruefbar ist, ohne einen Orchestrator
    zu bauen: Was Angriff ist, steht in ANGRIFFS_AKTIONEN, und ohne Freigabe
    fliegt es raus - nicht still, sondern gezaehlt.
    """
    erlaubt, uebersprungen = [], []
    for eintrag in eintraege or []:
        name = (eintrag or {}).get("b_class") or ""
        if name in ANGRIFFS_AKTIONEN and not angriff_erlaubt:
            uebersprungen.append(name)
        else:
            erlaubt.append(eintrag)
    return erlaubt, uebersprungen

class Orchestrator:
    def __init__(self):
        """Initialise the orchestrator"""
        self.shared_data = shared_data
        self.actions = []  # List of actions to be executed
        self.standalone_actions = []  # List of standalone actions to be executed
        self.failed_scans_count = 0  # Count the number of failed scans
        self.network_scanner = None
        self.last_vuln_scan_time = datetime.min  # Set the last vulnerability scan time to the minimum datetime value
        # Prüfungen ohne CVE (SMB-Signierung, Web-Oberflächen). Eigener Takt,
        # weil ein Seitenaufbau sie nie auslösen darf.
        self.last_pruefer_lauf = datetime.min
        # Das Gedaechtnis zuerst: es muss stehen, bevor der erste Lauf schreibt.
        try:
            self.history = History(self.shared_data)
        except Exception as exc:
            logger.error(f"Gedaechtnis nicht verfuegbar: {exc}")
            self.history = None
        self.load_actions()  # Load all actions from the actions file
        actions_loaded = [action.__class__.__name__ for action in self.actions + self.standalone_actions]  # Get the names of the loaded actions
        logger.info(f"Actions loaded: {actions_loaded}")
        self.semaphore = threading.Semaphore(10)  # Limit the number of active threads to 10
        # Mehrere Hosts gleichzeitig. Drei ist gemessen: vier belegen bereits
        # einen ganzen Kern (GIL), sechs bringen nichts mehr (tools/messung_real.py).
        self.host_pool = HostPool(self.shared_data.config.get("parallel_hosts", 3), logger)
        self._schreibsperre = threading.Lock()  # eine Datei, ein Schreiber

    def load_actions(self):
        """Load all actions from the actions file"""
        self.actions_dir = self.shared_data.actions_dir
        with open(self.shared_data.actions_file, 'r') as file:
            actions_config = json.load(file)
        gemischt = angriff_erlaubt(self.shared_data.config)
        actions_config, uebersprungen = filtere_aktionen(actions_config, gemischt)
        if uebersprungen:
            logger.info(
                f"Angriffswerkzeug aus: {len(uebersprungen)} Aktionen uebersprungen "
                f"({', '.join(sorted(set(uebersprungen)))}). "
                "Einschalten nur mit attack_actions_enabled = true.")
        elif gemischt:
            # Wer den Schalter umlegt, soll es beim naechsten Start im Protokoll
            # sehen - und nicht glauben, hier laufe noch ein Scanner.
            logger.warning(
                f"ANGRIFFSMODUS: attack_actions_enabled ist an. "
                f"{len(ANGRIFFS_AKTIONEN)} geerbte Aktionen duerfen laufen "
                f"({', '.join(sorted(ANGRIFFS_AKTIONEN))}). "
                "Dieses Geraet ist damit kein reiner Scanner mehr.")

        for action in actions_config:
            module_name = action["b_module"]
            if module_name == 'scanning':
                self.load_scanner(module_name)
            elif module_name == 'nmap_vuln_scanner':
                self.load_nmap_vuln_scanner(module_name)
            else:
                self.load_action(module_name, action)

    def load_scanner(self, module_name):
        """Load the network scanner"""
        module = importlib.import_module(f'actions.{module_name}')
        b_class = getattr(module, 'b_class')
        self.network_scanner = getattr(module, b_class)(self.shared_data)

    def load_nmap_vuln_scanner(self, module_name):
        """Load the nmap vulnerability scanner

        Ueber importlib wie die Nachbarn: ein fester Import zog pandas in jeden
        Aufrufer - auch in einen Test, der nur die Ablaufsteuerung prueft.
        """
        modul = importlib.import_module(f'actions.{module_name}')
        self.nmap_vuln_scanner = getattr(modul, 'NmapVulnScanner')(self.shared_data)

    def load_action(self, module_name, action):
        """Load an action from the actions file"""
        module = importlib.import_module(f'actions.{module_name}')
        try:
            b_class = action["b_class"]
            action_instance = getattr(module, b_class)(self.shared_data)
            action_instance.action_name = b_class
            action_instance.port = action.get("b_port")
            action_instance.b_parent_action = action.get("b_parent")
            if action_instance.port == 0:
                self.standalone_actions.append(action_instance)
            else:
                self.actions.append(action_instance)
        except AttributeError as e:
            logger.error(f"Module {module_name} is missing required attributes: {e}")

    def neue_aktion(self, aktion):
        """Eine eigene Instanz je Host.

        Die Aktionsobjekte tragen Zustand: Warteschlange, Ergebnisliste, Zaehler
        der Taktung. Zwei Hosts duerfen sich nie dasselbe Objekt teilen, sonst
        arbeitet der eine in der Warteschlange des anderen.
        """
        import importlib
        modul = importlib.import_module(aktion.__class__.__module__)
        neu = getattr(modul, aktion.__class__.__name__)(self.shared_data)
        # Diese drei setzt load_action aus der Aktionsliste - sie stehen NICHT in
        # der Klasse. Ohne sie fehlt der Kopie b_parent_action (AttributeError).
        neu.action_name = aktion.action_name
        neu.port = aktion.port
        neu.b_parent_action = aktion.b_parent_action
        return neu

    def host_aktion(self, aktion, row, current_data):
        """Eine Aktion (samt Kindaktionen) fuer einen Host ausfuehren."""
        eigene = self.neue_aktion(aktion)
        ip, ports = row["IPs"], row["Ports"].split(';')
        if not self.execute_action(eigene, ip, ports, row, aktion.action_name, current_data):
            return False

        for kind in self.actions:
            if kind.b_parent_action != aktion.action_name:
                continue
            if self.execute_action(self.neue_aktion(kind), ip, ports, row, kind.action_name, current_data):
                self.shared_data.bjornorch_status = kind.action_name
                break
        self.shared_data.bjornorch_status = aktion.action_name
        return True

    def process_alive_ips(self, current_data):
        """Alle lebenden Hosts bearbeiten - bis zu `parallel_hosts` gleichzeitig.

        Vorher lief Host fuer Host. Eine Sperre oder eine Taktpause auf einem Ziel
        hielt damit den ganzen Lauf an; jetzt arbeiten zwei bis drei Hosts
        nebeneinander, und ein wartendes Ziel blockiert die anderen nicht.

        Was das nicht leistet: mehr Durchsatz als ein Kern hergibt. Gemessen
        kostet ein Versuch 16 ms Rechenzeit, und wegen der GIL kommt ein Prozess
        nicht ueber etwa 57 Versuche je Sekunde (tools/messung_real.py).
        """
        any_action_executed = False

        for action in self.actions:
            if action.b_parent_action is not None:
                continue
            # Der Pool braucht hashbare Schluessel. Zeilen sind dicts - also
            # ueber die IP gehen und die Zeile in der Aufgabe nachschlagen.
            zeilen = {row["IPs"]: row for row in current_data if row["Alive"] == '1'}
            if not zeilen:
                continue
            ergebnisse = self.host_pool.ausfuehren(
                list(zeilen), lambda ip: self.host_aktion(action, zeilen[ip], current_data))
            if any(ergebnisse.values()):
                any_action_executed = True
                self.shared_data.bjornorch_status = action.action_name

        for child_action in self.actions:
            if not child_action.b_parent_action:
                continue
            for row in current_data:
                if row["Alive"] != '1':
                    continue
                ip, ports = row["IPs"], row["Ports"].split(';')
                with self.semaphore:
                    if self.execute_action(self.neue_aktion(child_action), ip, ports, row,
                                           child_action.action_name, current_data):
                        any_action_executed = True
                        self.shared_data.bjornorch_status = child_action.action_name
                        break

        return any_action_executed

    def execute_action(self, action, ip, ports, row, action_key, current_data):
        """Execute an action on a target"""
        if hasattr(action, 'port') and str(action.port) not in ports:
            return False

        # Check parent action status
        if action.b_parent_action:
            parent_status = row.get(action.b_parent_action, "")
            if 'success' not in parent_status:
                return False  # Skip child action if parent action has not succeeded

        # Check if the action is already successful and if retries are disabled for successful actions
        if 'success' in row[action_key]:
            if not self.shared_data.retry_success_actions:
                return False
            else:
                try:
                    last_success_time = datetime.strptime(row[action_key].split('_')[1] + "_" + row[action_key].split('_')[2], "%Y%m%d_%H%M%S")
                    if datetime.now() < last_success_time + timedelta(seconds=self.shared_data.success_retry_delay):
                        retry_in_seconds = (last_success_time + timedelta(seconds=self.shared_data.success_retry_delay) - datetime.now()).seconds
                        formatted_retry_in = str(timedelta(seconds=retry_in_seconds))
                        logger.warning(f"Skipping action {action.action_name} for {ip}:{action.port} due to success retry delay, retry possible in: {formatted_retry_in}")
                        return False  # Skip if the success retry delay has not passed
                except ValueError as ve:
                    logger.error(f"Error parsing last success time for {action.action_name}: {ve}")

        last_failed_time_str = row.get(action_key, "")
        if 'failed' in last_failed_time_str:
            try:
                last_failed_time = datetime.strptime(last_failed_time_str.split('_')[1] + "_" + last_failed_time_str.split('_')[2], "%Y%m%d_%H%M%S")
                if datetime.now() < last_failed_time + timedelta(seconds=self.shared_data.failed_retry_delay):
                    retry_in_seconds = (last_failed_time + timedelta(seconds=self.shared_data.failed_retry_delay) - datetime.now()).seconds
                    formatted_retry_in = str(timedelta(seconds=retry_in_seconds))
                    logger.warning(f"Skipping action {action.action_name} for {ip}:{action.port} due to failed retry delay, retry possible in: {formatted_retry_in}")
                    return False  # Skip if the retry delay has not passed
            except ValueError as ve:
                logger.error(f"Error parsing last failed time for {action.action_name}: {ve}")

        try:
            logger.info(f"Executing action {action.action_name} for {ip}:{action.port}")
            self.shared_data.bjornstatustext2 = ip
            result = action.execute(ip, str(action.port), row, action_key)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            if result == 'success':
                row[action_key] = f'success_{timestamp}'
            else:
                row[action_key] = f'failed_{timestamp}'
            with self._schreibsperre:
                self.shared_data.write_data(current_data)
            return result == 'success'
        except Exception as e:
            logger.error(f"Action {action.action_name} failed: {e}")
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            row[action_key] = f'failed_{timestamp}'
            with self._schreibsperre:
                self.shared_data.write_data(current_data)
            return False

    def execute_standalone_action(self, action, current_data):
        """Execute a standalone action"""
        row = next((r for r in current_data if r["MAC Address"] == "STANDALONE"), None)
        if not row:
            row = {
                "MAC Address": "STANDALONE",
                "IPs": "STANDALONE",
                "Hostnames": "STANDALONE",
                "Ports": "0",
                "Alive": "0"
            }
            current_data.append(row)

        action_key = action.action_name
        if action_key not in row:
            row[action_key] = ""

        # Check if the action is already successful and if retries are disabled for successful actions
        if 'success' in row[action_key]:
            if not self.shared_data.retry_success_actions:
                return False
            else:
                try:
                    last_success_time = datetime.strptime(row[action_key].split('_')[1] + "_" + row[action_key].split('_')[2], "%Y%m%d_%H%M%S")
                    if datetime.now() < last_success_time + timedelta(seconds=self.shared_data.success_retry_delay):
                        retry_in_seconds = (last_success_time + timedelta(seconds=self.shared_data.success_retry_delay) - datetime.now()).seconds
                        formatted_retry_in = str(timedelta(seconds=retry_in_seconds))
                        logger.warning(f"Skipping standalone action {action.action_name} due to success retry delay, retry possible in: {formatted_retry_in}")
                        return False  # Skip if the success retry delay has not passed
                except ValueError as ve:
                    logger.error(f"Error parsing last success time for {action.action_name}: {ve}")

        last_failed_time_str = row.get(action_key, "")
        if 'failed' in last_failed_time_str:
            try:
                last_failed_time = datetime.strptime(last_failed_time_str.split('_')[1] + "_" + last_failed_time_str.split('_')[2], "%Y%m%d_%H%M%S")
                if datetime.now() < last_failed_time + timedelta(seconds=self.shared_data.failed_retry_delay):
                    retry_in_seconds = (last_failed_time + timedelta(seconds=self.shared_data.failed_retry_delay) - datetime.now()).seconds
                    formatted_retry_in = str(timedelta(seconds=retry_in_seconds))
                    logger.warning(f"Skipping standalone action {action.action_name} due to failed retry delay, retry possible in: {formatted_retry_in}")
                    return False  # Skip if the retry delay has not passed
            except ValueError as ve:
                logger.error(f"Error parsing last failed time for {action.action_name}: {ve}")

        try:
            logger.info(f"Executing standalone action {action.action_name}")
            result = action.execute()
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            if result == 'success':
                row[action_key] = f'success_{timestamp}'
                logger.info(f"Standalone action {action.action_name} executed successfully")
            else:
                row[action_key] = f'failed_{timestamp}'
                logger.error(f"Standalone action {action.action_name} failed")
            with self._schreibsperre:
                self.shared_data.write_data(current_data)
            return result == 'success'
        except Exception as e:
            logger.error(f"Standalone action {action.action_name} failed: {e}")
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            row[action_key] = f'failed_{timestamp}'
            with self._schreibsperre:
                self.shared_data.write_data(current_data)
            return False

    def maybe_run_pruefer(self, current_data):
        """SMB-Signierung und Web-Oberflächen regelmäßig ansehen.

        Die beiden Prüfer standen als Werkzeug da, aber niemand rief sie auf:
        kein Lauf, keine Zeile in Befunden oder Bericht. Der Takt ist eigen,
        nicht an den Leerlauf gebunden - lange Bruteforce-Läufe dürfen ihn
        nicht aushungern (derselbe Fehler wie beim Schwachstellen-Lauf).
        """
        if not bool(self.shared_data.config.get("pruefer_enabled", True)):
            return
        intervall = max(5, int(self.shared_data.config.get("pruefer_intervall_minuten", 30) or 30))
        jetzt = datetime.now()
        if jetzt < self.last_pruefer_lauf + timedelta(minutes=intervall):
            return
        self.last_pruefer_lauf = jetzt
        try:
            import pruefer
            ergebnis = pruefer.sammle(current_data)
            pruefer.schreiben(ergebnis)
            logger.info("Prüfer: %d Hosts, %d hoch, %d Hinweise, %d ohne Beanstandung"
                        % (ergebnis["hosts_geprueft"], ergebnis["zaehlung"]["hoch"],
                           ergebnis["zaehlung"]["hinweis"], ergebnis["zaehlung"]["ok"]))
            # Aus dem frischen Prüferstand Vorschläge bauen. Nur Vorschläge -
            # ausgeführt wird nichts, der Mensch entscheidet (Design 10b).
            try:
                import reaktion
                vorher = len(reaktion.laden().get("vorschlaege") or [])
                bestand = reaktion.einarbeiten(reaktion.laden(), reaktion.aus_pruefer(ergebnis))
                reaktion.speichern(bestand)
                neu_anzahl = len(bestand.get("vorschlaege") or []) - vorher
                if neu_anzahl > 0:
                    logger.info(f"Heiler: {neu_anzahl} neue(r) Vorschlag/Vorschläge "
                                f"({len(bestand['vorschlaege'])} offen)")
            except Exception as exc:
                logger.error(f"Vorschläge nicht gebaut: {exc}")
        except Exception as exc:
            logger.error(f"Prüfer-Lauf fehlgeschlagen: {exc}")

    def maybe_run_vulnerability_scan(self, current_data):
        """Schwachstellen-Lauf, unabhaengig vom Leerlauf.

        Er hing vorher im Zweig "keine Ziele verfuegbar". Bei langen
        Bruteforce-Laeufen wird der nie erreicht: gemessen am 01.12.2026 stand
        der Orchestrator ueber eine Stunde in einem SMB-Bruteforce gegen einen
        einzigen Host, und der Schwachstellen-Lauf hatte nie begonnen.
        """
        if not self.shared_data.scan_vuln_running:
            return
        current_time = datetime.now()
        if current_time < self.last_vuln_scan_time + timedelta(seconds=self.shared_data.scan_vuln_interval):
            return
        try:
            logger.info("Starting vulnerability scans...")
            etwas_gescannt = False
            for row in current_data:
                if row["Alive"] != '1':
                    continue
                ip = row["IPs"]
                scan_status = row.get("NmapVulnScanner", "")
                if not self.vuln_scan_due(ip, scan_status):
                    continue
                with self.semaphore:
                    result = self.nmap_vuln_scanner.execute(ip, row, "NmapVulnScanner")
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    row["NmapVulnScanner"] = ('success_' if result == 'success' else 'failed_') + timestamp
                    if result == 'success':
                        etwas_gescannt = True
                    self.shared_data.write_data(current_data)
            self.last_vuln_scan_time = current_time
            if etwas_gescannt:
                # Was gerade gefunden wurde, soll gleich eingeordnet sein - der
                # Abgleich laeuft im Hintergrund und kostet nur beim ersten Mal
                # Netz (eine Anfrage je Produkt, eine Woche haltbar).
                try:
                    from findings import nach_scan
                    nach_scan()
                except Exception as exc:
                    logger.error(f"Befunde: Abgleich nach dem Scan nicht gestartet: {exc}")
        except Exception as e:
            logger.error(f"Error during vulnerability scan: {e}")

    def vuln_scan_due(self, ip, scan_status):
        """Wiederholungsabstand je Host pruefen (Erfolg und Fehlschlag getrennt)."""
        for marker, delay, allowed in (
            ('success', self.shared_data.success_retry_delay, self.shared_data.retry_success_actions),
            ('failed', self.shared_data.failed_retry_delay, True),
        ):
            if marker not in scan_status:
                continue
            try:
                stamp = datetime.strptime(scan_status.split('_')[1] + "_" + scan_status.split('_')[2], "%Y%m%d_%H%M%S")
            except (IndexError, ValueError):
                return True
            if marker == 'success' and not allowed:
                logger.warning(f"Skipping vulnerability scan for {ip}: retry on success is disabled.")
                return False
            if datetime.now() < stamp + timedelta(seconds=delay):
                rest = (stamp + timedelta(seconds=delay) - datetime.now()).seconds
                logger.warning(f"Skipping vulnerability scan for {ip}, retry possible in: {timedelta(seconds=rest)}")
                return False
            return True
        return True

    def run(self):
        """Run the orchestrator cycle to execute actions"""
        #Run the scanner a first time to get the initial data
        self.shared_data.bjornorch_status = "NetworkScanner"
        self.shared_data.bjornstatustext2 = "First scan..."
        if self.network_scanner is None:
            # Ohne Scanner gibt es nichts zu tun; eine stille AttributeError
            # waere der schlechtere Ausgang.
            logger.error("Kein NetworkScanner geladen - Lauf nicht gestartet.")
            return
        self.network_scanner.scan()
        self.shared_data.bjornstatustext2 = ""
        while not self.shared_data.orchestrator_should_exit:
            current_data = self.shared_data.read_data()
            # Eigener Zeitplan, nicht an den Leerlauf gebunden.
            self.maybe_run_vulnerability_scan(current_data)
            self.maybe_run_pruefer(current_data)
            # Gedaechtnis am Anfang des Durchlaufs: am Ende kann er Stunden
            # spaeter sein, wenn Aktionen laufen. Die Signatur verhindert
            # Zeilen ohne Aenderung.
            if self.history is not None:
                try:
                    neu = self.history.record(current_data)
                    if neu:
                        logger.info("Verlauf: " + ", ".join(
                            f"{len(v)} {k}" for k, v in neu.items() if v))
                except Exception as exc:
                    logger.error(f"Verlauf konnte nicht geschrieben werden: {exc}")
            any_action_executed = False
            action_executed_status = None
            action_retry_pending = False
            any_action_executed = self.process_alive_ips(current_data)

            for action in self.actions:
                for row in current_data:
                    if row["Alive"] != '1':
                        continue
                    ip, ports = row["IPs"], row["Ports"].split(';')
                    action_key = action.action_name

                    if action.b_parent_action is None:
                        with self.semaphore:
                            if self.execute_action(action, ip, ports, row, action_key, current_data):
                                action_executed_status = action_key
                                any_action_executed = True
                                self.shared_data.bjornorch_status = action_executed_status

                                for child_action in self.actions:
                                    if child_action.b_parent_action == action_key:
                                        with self.semaphore:
                                            if self.execute_action(child_action, ip, ports, row, child_action.action_name, current_data):
                                                action_executed_status = child_action.action_name
                                                self.shared_data.bjornorch_status = action_executed_status
                                                break
                                break

            for child_action in self.actions:
                if child_action.b_parent_action:
                    action_key = child_action.action_name
                    for row in current_data:
                        ip, ports = row["IPs"], row["Ports"].split(';')
                        with self.semaphore:
                            if self.execute_action(child_action, ip, ports, row, action_key, current_data):
                                action_executed_status = child_action.action_name
                                any_action_executed = True
                                self.shared_data.bjornorch_status = action_executed_status
                                break

            self.shared_data.write_data(current_data)


            if not any_action_executed:
                self.shared_data.bjornorch_status = "IDLE"
                self.shared_data.bjornstatustext2 = ""
                logger.info("No available targets. Running network scan...")
                if self.network_scanner:
                    self.shared_data.bjornorch_status = "NetworkScanner"
                    self.network_scanner.scan()
                     # Relire les données mises à jour après le scan
                    current_data = self.shared_data.read_data()
                    any_action_executed = self.process_alive_ips(current_data)


                else:
                    logger.warning("No network scanner available.")
                self.failed_scans_count += 1
                if self.failed_scans_count >= 1:
                    for action in self.standalone_actions:
                        with self.semaphore:
                            if self.execute_standalone_action(action, current_data):
                                self.failed_scans_count = 0
                                break
                    idle_start_time = datetime.now()
                    idle_end_time = idle_start_time + timedelta(seconds=self.shared_data.scan_interval)
                    # Nicht jede Sekunde eine Zeile: am 13.12.2026 waren das
                    # ueber 2500 Zeilen am Tag und 78 MB Protokoll, in dem
                    # echte Fehler untergingen. Gemeldet wird der Start des
                    # Wartens und dann jede volle Minute.
                    letzte_meldung = None
                    while datetime.now() < idle_end_time:
                        if self.shared_data.orchestrator_should_exit:
                            break
                        remaining_time = (idle_end_time - datetime.now()).seconds
                        self.shared_data.bjornorch_status = "IDLE"
                        self.shared_data.bjornstatustext2 = ""
                        if letzte_meldung != remaining_time // 60:
                            letzte_meldung = remaining_time // 60
                            logger.info(f"Keine neuen Ziele, naechster Scan in {remaining_time // 60 + 1} min")
                        sys.stdout.write('\x1b[1A\x1b[2K')
                        time.sleep(1)
                    self.failed_scans_count = 0
                    continue
            else:
                self.failed_scans_count = 0
                action_retry_pending = True

            if action_retry_pending:
                self.failed_scans_count = 0

if __name__ == "__main__":
    orchestrator = Orchestrator()
    orchestrator.run()
