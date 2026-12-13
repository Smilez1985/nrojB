# epd_helper.py

import importlib
import logging

from PIL import Image

# Bjorns Logger statt des Standard-Loggers: nur der schreibt in data/logs.
try:
    from logger import Logger
    logger = Logger(name="epd_helper.py", level=logging.INFO)
except Exception:  # Logger darf das Panel nie verhindern
    logger = logging.getLogger(__name__)

class OhnePanel:
    """Kein Panel - und das ausgesprochen.

    Wenn die Erkennung keinen eindeutigen Treiber liefert, wird KEIN Treiber
    geladen. Ein falsch geladener schreibt ein falsches Bild; keiner schreibt
    gar keins, und der Grund steht im Log. Dieselbe Haltung wie Chimeras
    NullPanel: lieber nichts anzeigen als Unsinn.
    """

    dual_plane = False
    epd = None

    def __init__(self, grund=""):
        self.grund = grund
        logger.warning(f"Kein Panel geladen: {grund or 'nicht erkannt'}")

    def init_full_update(self):
        return None

    def init_partial_update(self):
        return None

    def display_full(self, image, red_image=None):
        return None

    def display_partial(self, image, red_image=None):
        return None

    def clear(self):
        return None


class EPDHelper:
    def __init__(self, epd_type, epd=None, modul=None):
        """`epd` und `modul` sind fuer Pruefungen ohne Hardware da.

        Ohne sie wird der Treiber geladen, wie bisher. Mit ihnen laesst sich die
        Reihenfolge der Aufrufe pruefen, ohne ein Panel zu besitzen.
        """
        self.epd_type = epd_type
        self._module: object | None = modul
        self.epd = epd if epd is not None else self._load_epd_module()

    @property
    def dual_plane(self):
        """True for panels that take a separate black and red buffer."""
        return bool(getattr(self._module, 'DUAL_PLANE', False))

    def _load_epd_module(self):
        try:
            epd_module_name = f'resources.waveshare_epd.{self.epd_type}'
            epd_module = importlib.import_module(epd_module_name)
            self._module = epd_module
            self._backend_protokollieren()
            return epd_module.EPD()
        except ImportError as e:
            logger.error(f"EPD module {self.epd_type} not found: {e}")
            raise
        except Exception as e:
            logger.error(f"Error loading EPD module {self.epd_type}: {e}")
            raise

    def _backend_protokollieren(self):
        """Welche Hardware-Anbindung hat der Treiber gewaehlt?

        epdconfig.py entscheidet das beim Import per `grep Raspberry
        /proc/cpuinfo` und faellt sonst still auf JetsonNano zurueck - dann
        bleiben die Pins falsch und das Panel schwarz, ohne jede Meldung.
        """
        try:
            config = importlib.import_module("resources.waveshare_epd.epdconfig")
            backend = getattr(config, "implementation", None)
            if backend is not None:
                logger.info(f"EPD-Anbindung: {type(backend).__name__}")
            else:
                logger.warning("EPD-Anbindung: epdconfig hat keine implementation gesetzt")
        except Exception as exc:
            logger.warning(f"EPD-Anbindung nicht feststellbar: {exc}")

    def init_full_update(self):
        try:
            if hasattr(self.epd, 'FULL_UPDATE'):
                self.epd.init(self.epd.FULL_UPDATE)
            elif hasattr(self.epd, 'lut_full_update'):
                self.epd.init(self.epd.lut_full_update)
            else:
                self.epd.init()
            logger.info("EPD full update initialization complete.")
        except Exception as e:
            logger.error(f"Error initializing EPD for full update: {e}")
            raise

    def init_partial_update(self):
        try:
            if hasattr(self.epd, 'PART_UPDATE'):
                self.epd.init(self.epd.PART_UPDATE)
            elif hasattr(self.epd, 'lut_partial_update'):
                self.epd.init(self.epd.lut_partial_update)
            else:
                self.epd.init()
            logger.info("EPD partial update initialization complete.")
        except Exception as e:
            logger.error(f"Error initializing EPD for partial update: {e}")
            raise

    def display_full(self, image, red_image=None):
        """Vollbild mit vollstaendiger Loeschung.

        Notwendig fuer die 3-Farb-Panels (DUAL_PLANE): ihr `init` waehlt eine
        schnelle Wellenform, die ein vorheriges Bild nur teilweise wegtreibt.
        Ohne `Clear()` bleibt der alte Text als Schatten stehen und der neue
        zeichnet sich darueber - am 05.12.2026 so gesehen: "IDLE" und
        "NetworkScanner" lagen uebereinander.

        Preis: ein Voll-Refresh dauert Sekunden und flackert. Ein Panel, das
        lesbar ist, ist das wert.
        """
        try:
            self.epd.init()
            # Clear() bleibt: es kostet einen zweiten 18-Sekunden-Refresh, aber
            # die schnelle Wellenform dieses Panels treibt ein vorheriges Bild
            # nur teilweise weg. Beide Ebenen zu schreiben ist notwendig, nicht
            # hinreichend - am 05.12.2026 standen Reste im Schwarz trotz
            # vollstaendigem Schreiben.
            self.epd.Clear()
            if self.dual_plane:
                if red_image is None:
                    red_image = Image.new('1', image.size, 255)
                self.epd.display(self.epd.getbuffer(image), self.epd.getbuffer(red_image))
            else:
                self.epd.display(self.epd.getbuffer(image))
            logger.info("EPD full display update complete.")
        except Exception as e:
            logger.error(f"Error during full display update: {e}")
            raise

    def display_partial(self, image, red_image=None):
        try:
            if self.dual_plane:
                # 3-colour panels expect both planes; anything not drawn on the
                # red plane stays paper-white.
                if red_image is None:
                    red_image = Image.new('1', image.size, 255)
                self.epd.display(self.epd.getbuffer(image), self.epd.getbuffer(red_image))
            elif hasattr(self.epd, 'displayPartial'):
                self.epd.displayPartial(self.epd.getbuffer(image))
            else:
                self.epd.display(self.epd.getbuffer(image))
            logger.info("Partial display update complete.")
        except Exception as e:
            logger.error(f"Error during partial display update: {e}")
            raise

    def clear(self):
        try:
            self.epd.Clear()
            logger.info("EPD cleared.")
        except Exception as e:
            logger.error(f"Error clearing EPD: {e}")
            raise