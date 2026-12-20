#display.py
# Description:
# This file, display.py, is responsible for managing the e-ink display of the nrojb project, updating it with relevant data and statuses.
# It initializes the display, manages multiple threads for updating shared data and vulnerability counts, and handles the rendering of information
# and images on the display.
#
# Key functionalities include:
# - Initializing the e-ink display (EPD) and handling any errors during initialization.
# - Creating and managing threads to periodically update shared data and vulnerability counts.
# - Rendering various statistics, status icons, and images on the e-ink display.
# - Handling updates to shared data from various sources, including CSV files and system commands.
# - Checking and displaying the status of Bluetooth, Wi-Fi, PAN, and USB connections.
# - Providing methods to update the display with comments from an AI (Commentaireia) and generating images dynamically.

import threading
import time
import os
import pandas as pd
import signal
import glob
import logging
import random
import sys
from PIL import Image, ImageDraw, ImageOps
from init_shared import shared_data
try:
    import tips as tipps
except Exception:  # ein fehlender Tipp darf die Anzeige nie verhindern
    tipps = None  
from comment import Commentaireia
import webaddr
from logger import Logger
import subprocess  

logger = Logger(name="display.py", level=logging.DEBUG)

class Display:
    # Stats whose non-zero value is worth a red pixel on 3-colour panels.
    CRITICAL_STATS = {2, 3, 6}  # vulnerabilities, credentials, zombies
    def __init__(self, shared_data):
        """Initialize the display and start the main image and shared data update threads."""
        self.shared_data = shared_data
        self.config = self.shared_data.config
        self.shared_data.status_detail = "Awakening..."
        self.commentaire_ia = Commentaireia()
        self.semaphore = threading.Semaphore(10)
        self.main_image = None
        self.last_signature = None
        self.manual_mode_txt = ""
        self.last_redraw = 0.0
        cfg = self.shared_data.config
        try:
            minutes = float(cfg.get('min_redraw_minutes', 10))
        except (TypeError, ValueError):
            minutes = 10.0
        # 1 Minute bis 1 Tag; kleiner waere Flackern, groesser waere Stillstand.
        self.min_redraw_interval = max(60.0, min(86400.0, minutes * 60.0))
        self.last_tipp = None      # ein neuer Tipp darf die Bremse umgehen
        self._web_addr = None      # Adresse der Web-Oberflaeche, s. web_address()
        self._web_addr_zeit = 0.0
        self.screen_reversed = self.shared_data.screen_reversed
        self.web_screen_reversed = self.shared_data.web_screen_reversed

        # Define frise positions for different display types
        self.frise_positions = {
            "epd2in7": {
                "x": 50,
                "y": 160
            },
            "default": {  # Default position for other display types
                "x": 0,
                "y": 160
            }
        }

        try:
            self.epd_helper = self.shared_data.epd_helper
            if self.epd_helper.dual_plane:
                # Nach einem Neustart steht das letzte Bild noch auf dem Panel.
                # Einmal loeschen, damit der erste Frame auf Weiss beginnt.
                self.epd_helper.init_full_update()
                self.epd_helper.clear()
            else:
                self.epd_helper.init_partial_update()
            logger.info("Display initialization complete.")
        except Exception as e:
            logger.error(f"Error during display initialization: {e}")
            raise

        self.main_image_thread = threading.Thread(target=self.update_main_image)
        self.main_image_thread.daemon = True
        self.main_image_thread.start()

        self.update_shared_data_thread = threading.Thread(target=self.schedule_update_shared_data)
        self.update_shared_data_thread.daemon = True
        self.update_shared_data_thread.start()

        self.update_vuln_count_thread = threading.Thread(target=self.schedule_update_vuln_count)
        self.update_vuln_count_thread.daemon = True
        self.update_vuln_count_thread.start()

        self.scale_factor_x = self.shared_data.scale_factor_x
        self.scale_factor_y = self.shared_data.scale_factor_y

    def get_frise_position(self):
        """Get the frise position based on the display type."""
        display_type = self.config.get("epd_type", "default")
        position = self.frise_positions.get(display_type, self.frise_positions["default"])
        return (
            int(position["x"] * self.scale_factor_x),
            int(position["y"] * self.scale_factor_y)
        )

    def schedule_update_shared_data(self):
        """Periodically update the shared data with the latest system information."""
        while not self.shared_data.display_should_exit:
            self.update_shared_data()
            time.sleep(25)

    def schedule_update_vuln_count(self):
        """Periodically update the vulnerability count on the display."""
        while not self.shared_data.display_should_exit:
            self.update_vuln_count()
            time.sleep(300)

    def update_main_image(self):
        """Update the main image on the display with the latest immagegen data."""
        while not self.shared_data.display_should_exit:
            try:
                self.shared_data.update_image_randomizer()
                if self.shared_data.imagegen:
                    self.main_image = self.shared_data.imagegen
                else:
                    logger.error("No image generated for current status.")
                time.sleep(random.uniform(self.shared_data.image_display_delaymin, self.shared_data.image_display_delaymax))
            except Exception as e:
                logger.error(f"An error occurred in update_main_image: {e}")

    def get_open_files(self):
        """Get the number of open FD files on the system."""
        try:
            open_files = len(glob.glob('/proc/*/fd/*'))
            logger.debug(f"FD : {open_files}")
            return open_files
        except Exception as e:
            logger.error(f"Error getting open files: {e}")
            return None
        
    def update_vuln_count(self):
        """Update the vulnerability count on the display."""
        with self.semaphore:
            try:
                if not os.path.exists(self.shared_data.vuln_summary_file):
                    df = pd.DataFrame(columns=["IP", "Hostname", "MAC Address", "Port", "Vulnerabilities"])
                    df.to_csv(self.shared_data.vuln_summary_file, index=False)
                    self.shared_data.vulnnbr = 0
                    logger.info("Vulnerability summary file created.")
                else:
                    if os.path.exists(self.shared_data.netkbfile):
                        with open(self.shared_data.netkbfile, 'r') as file:
                            netkb_df = pd.read_csv(file)
                            alive_macs = set(netkb_df[(netkb_df["Alive"] == 1) & (netkb_df["MAC Address"] != "STANDALONE")]["MAC Address"])
                    else:
                        alive_macs = set()

                    with open(self.shared_data.vuln_summary_file, 'r') as file:
                        df = pd.read_csv(file)
                        all_vulnerabilities = set()

                        for index, row in df.iterrows():
                            mac_address = row["MAC Address"]
                            if mac_address in alive_macs and mac_address != "STANDALONE":
                                vulnerabilities = row["Vulnerabilities"]
                                if pd.isna(vulnerabilities) or not isinstance(vulnerabilities, str):
                                    continue

                                if vulnerabilities and isinstance(vulnerabilities, str):
                                    all_vulnerabilities.update(vulnerabilities.split("; "))

                        self.shared_data.vulnnbr = len(all_vulnerabilities)
                        logger.debug(f"Updated vulnerabilities count: {self.shared_data.vulnnbr}")

                    if os.path.exists(self.shared_data.livestatusfile):
                        with open(self.shared_data.livestatusfile, 'r+') as livestatus_file:
                            livestatus_df = pd.read_csv(livestatus_file)
                            livestatus_df.loc[0, 'Vulnerabilities Count'] = self.shared_data.vulnnbr
                            livestatus_df.to_csv(self.shared_data.livestatusfile, index=False)
                            logger.debug(f"Updated livestatusfile with vulnerability count: {self.shared_data.vulnnbr}")
                    else:
                        logger.error(f"Livestatusfile {self.shared_data.livestatusfile} does not exist.")
            except Exception as e:
                logger.error(f"An error occurred in update_vuln_count: {e}")

    def update_shared_data(self):
        """Update the shared data with the latest system information."""
        with self.semaphore:
            try:
                with open(self.shared_data.livestatusfile, 'r') as file:
                    livestatus_df = pd.read_csv(file)
                    self.shared_data.portnbr = livestatus_df['Total Open Ports'].iloc[0]
                    self.shared_data.targetnbr = livestatus_df['Alive Hosts Count'].iloc[0]
                    self.shared_data.networkkbnbr = livestatus_df['All Known Hosts Count'].iloc[0]
                    self.shared_data.vulnnbr = livestatus_df['Vulnerabilities Count'].iloc[0]

                crackedpw_files = glob.glob(f"{self.shared_data.crackedpwddir}/*.csv")

                total_passwords = 0
                for file in crackedpw_files:
                    with open(file, 'r') as f:
                        total_passwords += len(pd.read_csv(f, usecols=[0]))

                self.shared_data.crednbr = total_passwords

                # Punktdateien zaehlen nicht: ein leeres Verzeichnis enthaelt
                # .gitkeep und meldete sonst "1 Zombie".
                self.shared_data.datanbr = self.count_real_files(self.shared_data.datastolendir)
                self.shared_data.zombiesnbr = self.count_real_files(self.shared_data.zombiesdir)
                total_attacks = sum([len(files) for r, d, files in os.walk(self.shared_data.actions_dir) if not r.endswith("__pycache__")]) - 2

                self.shared_data.attacksnbr = total_attacks

                self.shared_data.update_stats()
                self.shared_data.manual_mode = self.is_manual_mode()
                if self.shared_data.manual_mode:
                    self.manual_mode_txt = "M"
                else:
                    self.manual_mode_txt = "A"
                self.shared_data.wifi_connected = self.is_wifi_connected()
                self.shared_data.usb_active = self.is_usb_connected()
                self.get_open_files()

            except (FileNotFoundError, pd.errors.EmptyDataError) as e:
                logger.error(f"Error: {e}")
            except Exception as e:
                logger.error(f"Error updating shared data: {e}")

    @staticmethod
    def count_real_files(root):
        """Dateien zaehlen, aber keine Punktdateien wie .gitkeep."""
        return sum(1 for _, _, files in os.walk(root)
                   for name in files if not name.startswith('.'))

    # Reihenfolge muss zu frame_signature() passen (nur fuer das Log).
    SIGNATURE_FIELDS = (
        "targetnbr", "portnbr", "vulnnbr", "crednbr", "coinnbr", "levelnbr",
        "zombiesnbr", "networkkbnbr", "datanbr", "attacksnbr",
        "status1", "status2", "kommentar", "modus", "wlan", "pan", "usb", "web",
    )

    def web_address(self):
        """Adresse der Web-Oberflaeche, so wie der Nutzer sie in den Browser tippt.

        Die IP kann sich mit dem Netz aendern; deshalb alle 60 s neu gelesen.
        """
        jetzt = time.time()
        if self._web_addr and jetzt - self._web_addr_zeit < 60:
            return self._web_addr
        try:
            ips = self.shared_data.get_local_ips()
        except Exception:
            ips = []
        self._web_addr = webaddr.web_address(ips)
        self._web_addr_zeit = jetzt
        return self._web_addr

    def frame_signature(self):
        """Alles, was auf dem Bild landet. Gleiche Signatur = gleiches Bild."""
        d = self.shared_data
        return (
            d.targetnbr, d.portnbr, d.vulnnbr, d.crednbr, d.coinnbr, d.levelnbr,
            d.zombiesnbr, d.networkkbnbr, d.datanbr, d.attacksnbr,
            d.status_text, d.status_detail, d.say_text,
            self.manual_mode_txt, d.wifi_connected, d.pan_connected, d.usb_active,
            self.web_address(),
        )

    def display_comment(self, status):
        """Display the comment based on the status of the Orchestrator."""
        comment = self.commentaire_ia.get_commentaire(status)
        if comment:
            self.shared_data.say_text = comment
            self.shared_data.status_text = self.shared_data.orch_status
        else:
            pass

    # # # def is_bluetooth_connected(self):
    # # #     """
    # # #     Check if any device is connected to the Bluetooth (pan0) interface by checking the output of 'ip neigh show dev pan0'.
    # # #     """
    # # #     try:
    # # #         result = subprocess.Popen(['ip', 'neigh', 'show', 'dev', 'pan0'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    # # #         output, error = result.communicate()
    # # #         if result.returncode != 0:
    # # #             logger.error(f"Error executing 'ip neigh show dev pan0': {error}")
    # # #             return False
    # # #         return bool(output.strip())
    # # #     except Exception as e:
    # # #         logger.error(f"Error checking Bluetooth connection status: {e}")
    # # #         return False

    def is_wifi_connected(self):
        """Check if WiFi is connected by checking the current SSID."""
        try:
            result = subprocess.Popen(['iwgetid', '-r'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ssid, error = result.communicate()
            if result.returncode != 0:
                logger.error(f"Error executing 'iwgetid -r': {error}")
                return False
            return bool(ssid.strip())
        except Exception as e:
            logger.error(f"Error checking WiFi status: {e}")
            return False

    def is_manual_mode(self):
        """Check if the Orchestrator is in manual mode."""
        return self.shared_data.manual_mode

    def is_interface_connected(self, interface):
        """Check if any device is connected to the specified interface."""
        try:
            result = subprocess.Popen(['ip', 'neigh', 'show', 'dev', interface], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            output, error = result.communicate()
            if result.returncode != 0:
                logger.error(f"Error executing 'ip neigh show dev {interface}': {error}")
                return False
            return bool(output.strip())
        except Exception as e:
            logger.error(f"Error checking connection status on {interface}: {e}")
            return False

    def is_usb_connected(self):
        """Check if any device is connected to the USB interface.

        Erst nachsehen, ob es die Schnittstelle gibt: auf diesem Geraet fehlt
        usb0, und der Aufruf scheiterte dadurch alle 25 Sekunden — gemessen am
        13.12.2026 waren das 2965 von 3013 ERROR-Zeilen am Tag. Jeder davon ist ein fork; bei knapper Aufgaben-Grenze geht
        deshalb die Parallelitaet verloren (cgroup: fork rejected).
        """
        try:
            if not os.path.exists('/sys/class/net/usb0'):
                return False
            result = subprocess.Popen(['ip', 'neigh', 'show', 'dev', 'usb0'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            output, error = result.communicate()
            if result.returncode != 0:
                logger.warning(f"'ip neigh show dev usb0' lieferte rc {result.returncode}: {error.strip()[:80]}")
                return False
            return bool(output.strip())
        except Exception as e:
            logger.error(f"Error checking USB connection status: {e}")
            return False

    def run(self):
        """Main loop for updating the EPD display with shared data."""
        self.manual_mode_txt = ""
        while not self.shared_data.display_should_exit:
            try:
                self.display_comment(self.shared_data.orch_status)
                # Liegen Befunde vor, sagt die Blase, was zu tun ist - statt
                # eines Filmzitats. Der Tipp rechnet im Hintergrund und ohne
                # Netz; hier wird nur abgeholt, was schon fertig ist.
                if tipps is not None:
                    try:
                        kurz = tipps.hole()
                        if kurz:
                            self.shared_data.say_text = kurz
                            if kurz != self.last_tipp:
                                # Ein neuer Kurztipp ist eine Meldung, keine
                                # Bildkosmetik: er darf den Mindestabstand
                                # zwischen zwei Bildern überspringen.
                                self.last_tipp = kurz
                                self.last_redraw = 0.0
                    except Exception as exc:
                        logger.error(f"Tipp nicht abrufbar: {exc}")
                else:
                    logger.warning("Tipp-Modul nicht geladen")
                # Ein 3-Farb-Panel kennt kein Partial-Update: jeder Aufruf ist
                # ein Voll-Refresh (Sekunden, Flackern, Verschleiss). Also nur
                # zeichnen, wenn das Bild wirklich anders aussieht.
                signature = self.frame_signature()
                if signature == self.last_signature:
                    time.sleep(self.shared_data.screen_delay)
                    continue
                if self.last_signature is not None:
                    changed = [name for name, old, new in zip(self.SIGNATURE_FIELDS,
                                                              self.last_signature, signature)
                               if old != new]
                    since = time.time() - self.last_redraw
                    if since < self.min_redraw_interval:
                        time.sleep(self.shared_data.screen_delay)
                        continue
                    logger.info(f"Neu gezeichnet nach {int(since)} s, geaendert: "
                                f"{', '.join(changed) or 'nur Bilddaten'}")
                # Ein 3-Farb-Panel hat keinen Teil-Update: sein init waehlt eine
                # schnelle Wellenform, die das vorherige Bild stehen laesst.
                # Ohne Clear() schreibt sich der neue Text ueber den alten.
                if not self.epd_helper.dual_plane:
                    self.epd_helper.init_partial_update()
                image = Image.new('1', (self.shared_data.width, self.shared_data.height))
                draw = ImageDraw.Draw(image)
                # 3-colour panels get a second plane: the mode letter and the
                # three critical counters live there, everything else stays on
                # the black plane.
                red_image = None
                red_draw = None
                if self.epd_helper.dual_plane:
                    red_image = Image.new('1', (self.shared_data.width, self.shared_data.height), 255)
                    red_draw = ImageDraw.Draw(red_image)
                mode_draw = red_draw if red_draw is not None else draw
                draw.rectangle((0, 0, self.shared_data.width, self.shared_data.height), fill=255)
                # The title is the ancestor's name, mirrored: the word reads
                # "nrojb" and nothing else changes. Only the title is flipped -
                # the counters and the status text below stay legible.
                title = Image.new("1", (self.shared_data.width, int(28 * self.scale_factor_y)), 255)
                ImageDraw.Draw(title).text(
                    (int(37 * self.scale_factor_x), int(5 * self.scale_factor_y)),
                    "BJORN", font=self.shared_data.font_viking, fill=0)
                image.paste(ImageOps.mirror(title), (0, 0))
                mode_draw.text((int(110 * self.scale_factor_x), int(170 * self.scale_factor_y)), self.manual_mode_txt, font=self.shared_data.font_arial14, fill=0)
                
                if self.shared_data.wifi_connected:
                    image.paste(self.shared_data.wifi, (int(3 * self.scale_factor_x), int(3 * self.scale_factor_y)))
                # # # if self.shared_data.bluetooth_active:
                # # #     image.paste(self.shared_data.bluetooth, (int(23 * self.scale_factor_x), int(4 * self.scale_factor_y)))
                if self.shared_data.pan_connected:
                    image.paste(self.shared_data.connected, (int(104 * self.scale_factor_x), int(3 * self.scale_factor_y)))
                if self.shared_data.usb_active:
                    image.paste(self.shared_data.usb, (int(90 * self.scale_factor_x), int(4 * self.scale_factor_y)))

                stats = [
                    (self.shared_data.target, (int(8 * self.scale_factor_x), int(22 * self.scale_factor_y)), (int(28 * self.scale_factor_x), int(22 * self.scale_factor_y)), str(self.shared_data.targetnbr)),
                    (self.shared_data.port, (int(47 * self.scale_factor_x), int(22 * self.scale_factor_y)), (int(67 * self.scale_factor_x), int(22 * self.scale_factor_y)), str(self.shared_data.portnbr)),
                    (self.shared_data.vuln, (int(86 * self.scale_factor_x), int(22 * self.scale_factor_y)), (int(106 * self.scale_factor_x), int(22 * self.scale_factor_y)), str(self.shared_data.vulnnbr)),
                    (self.shared_data.cred, (int(8 * self.scale_factor_x), int(41 * self.scale_factor_y)), (int(28 * self.scale_factor_x), int(41 * self.scale_factor_y)), str(self.shared_data.crednbr)),
                    (self.shared_data.money, (int(3 * self.scale_factor_x), int(172 * self.scale_factor_y)), (int(3 * self.scale_factor_x), int(192 * self.scale_factor_y)), str(self.shared_data.coinnbr)),
                    (self.shared_data.level, (int(2 * self.scale_factor_x), int(205 * self.scale_factor_y)), (int(4 * self.scale_factor_x), int(225 * self.scale_factor_y)), str(self.shared_data.levelnbr)),
                    (self.shared_data.zombie, (int(47 * self.scale_factor_x), int(41 * self.scale_factor_y)), (int(67 * self.scale_factor_x), int(41 * self.scale_factor_y)), str(self.shared_data.zombiesnbr)),
                    (self.shared_data.networkkb, (int(102 * self.scale_factor_x), int(178 * self.scale_factor_y)), (int(102 * self.scale_factor_x), int(196 * self.scale_factor_y)), str(self.shared_data.networkkbnbr)),
                    (self.shared_data.data, (int(86 * self.scale_factor_x), int(41 * self.scale_factor_y)), (int(106 * self.scale_factor_x), int(41 * self.scale_factor_y)), str(self.shared_data.datanbr)),
                    (self.shared_data.attacks, (int(100 * self.scale_factor_x), int(208 * self.scale_factor_y)), (int(102 * self.scale_factor_x), int(226 * self.scale_factor_y)), str(self.shared_data.attacksnbr)),
                ]

                for idx, (img, img_pos, text_pos, text) in enumerate(stats):
                    image.paste(img, img_pos)
                    if red_draw is not None and idx in self.CRITICAL_STATS and text != "0":
                        red_draw.text(text_pos, text, font=self.shared_data.font_arial9, fill=0)
                    else:
                        draw.text(text_pos, text, font=self.shared_data.font_arial9, fill=0)

                self.shared_data.update_status_image()
                image.paste(self.shared_data.status_image, (int(3 * self.scale_factor_x), int(60 * self.scale_factor_y)))
                draw.text((int(35 * self.scale_factor_x), int(65 * self.scale_factor_y)), self.shared_data.status_text, font=self.shared_data.font_arial9, fill=0)
                draw.text((int(35 * self.scale_factor_x), int(75 * self.scale_factor_y)), self.shared_data.status_detail, font=self.shared_data.font_arial9, fill=0)

                # Get frise position based on display type
                frise_x, frise_y = self.get_frise_position()
                image.paste(self.shared_data.frise, (frise_x, frise_y))

                draw.rectangle((1, 1, self.shared_data.width - 1, self.shared_data.height - 1), outline=0)
                draw.line((1, 20, self.shared_data.width - 1, 20), fill=0)
                draw.line((1, 59, self.shared_data.width - 1, 59), fill=0)
                draw.line((1, 87, self.shared_data.width - 1, 87), fill=0)

                lines = self.shared_data.wrap_text(self.shared_data.say_text, self.shared_data.font_arialbold, self.shared_data.width - 4)
                y_text = int(90 * self.scale_factor_y)

                if self.main_image is not None:
                    bild = self.main_image
                    groesse = getattr(self.shared_data, "avatar_size", None)
                    if groesse and bild.size != (groesse, groesse):
                        bild = bild.resize((groesse, groesse))
                    image.paste(bild, (self.shared_data.x_center1, self.shared_data.y_bottom1))
                else:
                    logger.error("Main image not found in shared_data.")

                for line in lines:
                    draw.text((int(4 * self.scale_factor_x), y_text), line, font=self.shared_data.font_arialbold, fill=0)
                    y_text += (self.shared_data.font_arialbold.getbbox(line)[3] - self.shared_data.font_arialbold.getbbox(line)[1]) + 3

                # Die Webadresse steht unten, damit der Nutzer weiss, wo er die
                # Ergebnisse abliest. Schrift 9 passt gerade in 122 Pixel.
                draw.text((int(2 * self.scale_factor_x), int(238 * self.scale_factor_y)),
                          self.web_address(), font=self.shared_data.font_arial9, fill=0)

                if self.screen_reversed:
                    image = image.transpose(Image.ROTATE_180)
                    if red_image is not None:
                        red_image = red_image.transpose(Image.ROTATE_180)

                if self.epd_helper.dual_plane:
                    self.epd_helper.display_full(image, red_image)
                else:
                    self.epd_helper.display_partial(image, red_image)
                self.last_signature = signature
                self.last_redraw = time.time()

                if self.web_screen_reversed:
                    image = image.transpose(Image.ROTATE_180)
                    if red_image is not None:
                        red_image = red_image.transpose(Image.ROTATE_180)
                with open(os.path.join(self.shared_data.webdir, "screen.png"), 'wb') as img_file:
                    image.save(img_file)
                    img_file.flush()
                    os.fsync(img_file.fileno())

                if red_image is not None:
                    # Zweite Ebene separat ablegen: im screen.png steckt nur
                    # Schwarz/Weiss, sonst ist die rote Ebene nicht pruefbar.
                    with open(os.path.join(self.shared_data.webdir, "screen_red.png"), 'wb') as red_file:
                        red_image.save(red_file)
                        red_file.flush()
                        os.fsync(red_file.fileno())
                
                time.sleep(self.shared_data.screen_delay)
            except Exception as e:
                logger.error(f"An error occurred: {e}")

def handle_exit_display(signum, frame, display_thread=None):
    """Handle the exit signal and close the display.

    `display_thread` ist wahlfrei: nrojb.py ruft den Weg im Fehlerfall ohne
    Faden auf, und ein Aufraeumen, das am fehlenden Argument scheitert, ist
    keins.
    """
    # Kein 'global should_exit': den Namen gibt es im Modul nicht.
    shared_data.display_should_exit = True
    logger.info("Exit signal received. Waiting for the main loop to finish...")
    try:
        # Display hat kein .epd, sondern .epd_helper.epd - vorher lief der
        # Aufraeumweg immer in einen AttributeError und wurde still verschluckt.
        if main_loop and getattr(main_loop, "epd_helper", None):
            try:
                main_loop.epd_helper.epd.sleep()
            except Exception as exc:
                logger.error(f"EPD konnte nicht schlafen gelegt werden: {exc}")
    except Exception as e:
        logger.error(f"Error while closing the display: {e}")
    if display_thread is not None:
        display_thread.join()
    logger.info("Main loop finished. Clean exit.")
    sys.exit(0)

# Declare main_loop globally
main_loop = None

if __name__ == "__main__":
    try:
        logger.info("Starting main loop...")
        main_loop = Display(shared_data)
        display_thread = threading.Thread(target=main_loop.run)
        display_thread.start()
        logger.info("Main loop started.")
        
        signal.signal(signal.SIGINT, lambda signum, frame: handle_exit_display(signum, frame, display_thread))
        signal.signal(signal.SIGTERM, lambda signum, frame: handle_exit_display(signum, frame, display_thread))
    except Exception as e:
        logger.error(f"An exception occurred during program execution: {e}")
        handle_exit_display(signal.SIGINT, None, display_thread)
        sys.exit(1)