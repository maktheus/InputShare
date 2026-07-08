import secrets
import string
import threading

from dataclasses import dataclass
from queue import Queue
from zeroconf import ServiceBrowser, ServiceListener, Zeroconf

from utils.adb_controller import try_pairing
from utils.logger import LOGGER, LogType

# mDNS service type advertised by Android devices in
# "Pair device with QR code" mode (Wireless debugging)
ADB_PAIRING_SERVICE_TYPE = "_adb-tls-pairing._tcp.local."
SERVICE_NAME_PREFIX = "InputShare"
PAIRING_TIMEOUT = 10.0

@dataclass
class QRPairingSuccess: device_ip: str
@dataclass
class QRPairingFailure: pass

def _random_string(length: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))

class _PairingServiceListener(ServiceListener):
    def __init__(self, session: "QRPairingSession"):
        self.session = session

    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        LOGGER.write(LogType.Adb, "mDNS pairing service found: " + name)
        info = zc.get_service_info(type_, name)
        if info is None or info.port is None: return
        addresses = info.parsed_addresses()
        if len(addresses) == 0: return
        addr = f"{addresses[0]}:{info.port}"
        threading.Thread(
            target=self.session._pair_with,
            args=[addr],
            daemon=True,
        ).start()

    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None: pass
    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None: pass

class QRPairingSession:
    """Implements the ADB QR code pairing flow:

    1. Generate a name / password pair and render it as a QR code
       (format: WIFI:T:ADB;S:<name>;P:<password>;;)
    2. The Android device scans it and starts advertising an
       `_adb-tls-pairing._tcp` mDNS service
    3. Discover that service and run `adb pair <ip>:<port> <password>`

    Pairing results are pushed into `self.result_queue`.
    """

    def __init__(self) -> None:
        self.service_name = f"{SERVICE_NAME_PREFIX}-{_random_string(8)}"
        self.password = _random_string(8)
        self.result_queue: Queue[QRPairingSuccess | QRPairingFailure] = Queue()
        self.__zeroconf: Zeroconf | None = None
        self.__browser: ServiceBrowser | None = None
        self.__pairing_lock = threading.Lock()
        self.__finished = False

    @property
    def qr_content(self) -> str:
        return f"WIFI:T:ADB;S:{self.service_name};P:{self.password};;"

    def make_qr_image(self):
        import qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data(self.qr_content)
        qr.make(fit=True)
        return qr.make_image(fill_color="black", back_color="white").get_image()

    def start(self) -> None:
        if self.__zeroconf is not None: return
        self.__zeroconf = Zeroconf()
        self.__browser = ServiceBrowser(
            self.__zeroconf,
            ADB_PAIRING_SERVICE_TYPE,
            _PairingServiceListener(self))
        LOGGER.write(LogType.Adb, "QR pairing mDNS discovery started.")

    def stop(self) -> None:
        self.__finished = True
        if self.__browser is not None:
            self.__browser.cancel()
            self.__browser = None
        if self.__zeroconf is not None:
            self.__zeroconf.close()
            self.__zeroconf = None

    def _pair_with(self, addr: str) -> None:
        # devices other than the one that scanned the QR code may also
        # be in pairing mode; pair one at a time, wrong ones just fail
        with self.__pairing_lock:
            if self.__finished: return
            ret = try_pairing(addr, self.password, timeout=PAIRING_TIMEOUT)
            if self.__finished: return
            if ret:
                self.__finished = True
                device_ip = addr.rsplit(":", 1)[0]
                self.result_queue.put(QRPairingSuccess(device_ip))
            else:
                self.result_queue.put(QRPairingFailure())
