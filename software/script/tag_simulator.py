#!/usr/bin/env python3
"""
ChameleonUltra Tag Simulator
=============================
Simuliert ein RFID-Tag für eine bestimmte Dauer, um Reader zu testen.

Unterstützte Tag-Typen:
  mf1k      Mifare Classic 1K  (4- oder 7-Byte UID, HF 13.56 MHz)
  mf4k      Mifare Classic 4K  (4- oder 7-Byte UID, HF 13.56 MHz)
  mfmini    Mifare Mini        (4- oder 7-Byte UID, HF 13.56 MHz)
  ntag213   NTAG 213           (7-Byte UID, HF 13.56 MHz)
  ntag215   NTAG 215           (7-Byte UID, HF 13.56 MHz)
  ntag216   NTAG 216           (7-Byte UID, HF 13.56 MHz)
  em410x    EM410x             (5-Byte ID,  LF 125 kHz)

Beispiele:
  python tag_simulator.py --type mf1k --id DEADBEEF --duration 30
  python tag_simulator.py --type em410x --id AABBCCDDEE --duration 60
  python tag_simulator.py --type ntag213 --id 04A1B2C3D4E5F6 --duration 10 --slot 2
  python tag_simulator.py --type mf1k --id DEADBEEF --duration 0   # läuft bis Strg+C
  python tag_simulator.py --port COM3 --type mf1k --id 11223344 --duration 30
  python tag_simulator.py --type mf1k --id DEADBEEF --duration 30 --reset  # SOFT_RESET am Ende (kein FDS-Wipe)
"""


import struct
import sys
import time
import signal
import argparse
from pathlib import Path
from robot.api import logger

# Robot Framework integration (optional – CLI mode still works without it)
try:
    from robot.api.deco import keyword
    from robot.api import logger as rf_logger
    ROBOT_AVAILABLE = True
except ImportError:
    ROBOT_AVAILABLE = False
    rf_logger = None

# Sicherstellen, dass die Chameleon-Module gefunden werden
sys.path.insert(0, str(Path(__file__).parent))

try:
    from chameleon_com import ChameleonCom, OpenFailException, NotOpenException
    from chameleon_cmd import ChameleonCMD
    from chameleon_enum import Command, SlotNumber, Status, TagSpecificType, TagSenseType
except ImportError as e:
    print(f"Fehler: Chameleon-Module nicht gefunden – {e}")
    print("Stelle sicher, dass dieses Skript im Verzeichnis software/script liegt.")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Konfiguration der unterstützten Tag-Typen
# ---------------------------------------------------------------------------

TAG_CONFIGS = {
    "mf1k": {
        "name": "Mifare Classic 1K",
        "type": TagSpecificType.MIFARE_1024,
        "sense": TagSenseType.HF,
        "uid_lengths": [4, 7],
    },
    "mf4k": {
        "name": "Mifare Classic 4K",
        "type": TagSpecificType.MIFARE_4096,
        "sense": TagSenseType.HF,
        "uid_lengths": [4, 7],
    },
    "mfmini": {
        "name": "Mifare Mini",
        "type": TagSpecificType.MIFARE_Mini,
        "sense": TagSenseType.HF,
        "uid_lengths": [4, 7],
    },
    "ntag213": {
        "name": "NTAG 213",
        "type": TagSpecificType.NTAG_213,
        "sense": TagSenseType.HF,
        "uid_lengths": [7],
    },
    "ntag215": {
        "name": "NTAG 215",
        "type": TagSpecificType.NTAG_215,
        "sense": TagSenseType.HF,
        "uid_lengths": [7],
    },
    "ntag216": {
        "name": "NTAG 216",
        "type": TagSpecificType.NTAG_216,
        "sense": TagSenseType.HF,
        "uid_lengths": [7],
    },
    "em410x": {
        "name": "EM410x (125 kHz LF)",
        "type": TagSpecificType.EM410X,
        "sense": TagSenseType.LF,
        "uid_lengths": [5],
    },
}


# ---------------------------------------------------------------------------
# Hilfsfunktionen
# ---------------------------------------------------------------------------

def parse_hex_id(hex_str: str, expected_lengths: list[int]) -> bytes:
    """Parst eine Hex-Zeichenkette und prüft die erwartete Länge."""
    hex_str = hex_str.replace(":", "").replace(" ", "").upper()
    if len(hex_str) % 2 != 0:
        raise ValueError(f"Ungültige Hex-Länge: '{hex_str}' (ungerade Anzahl Zeichen)")
    try:
        data = bytes.fromhex(hex_str)
    except ValueError:
        raise ValueError(f"Ungültige Hex-Zeichen in: '{hex_str}'")
    if len(data) not in expected_lengths:
        lengths_str = " oder ".join(f"{n} Byte(s)" for n in expected_lengths)
        raise ValueError(
            f"ID-Länge {len(data)} Byte(s) nicht gültig für diesen Tag-Typ. "
            f"Erwartet: {lengths_str}."
        )
    return data


def auto_detect_port() -> str | None:
    """Versucht den ChameleonUltra-Port automatisch zu erkennen."""
    import serial.tools.list_ports
    for port in serial.tools.list_ports.comports():
        if port.vid == 0x6868 and port.pid == 0x8686:
            return port.device
    return None


def format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f} Sekunde(n)"
    elif seconds < 3600:
        return f"{seconds / 60:.1f} Minute(n)"
    else:
        return f"{seconds / 3600:.1f} Stunde(n)"


def print_status(msg: str, ok: bool = True):
    marker = "[OK]" if ok else "[!!]"
    print(f"  {marker} {msg}")


# ---------------------------------------------------------------------------
# Hauptlogik
# ---------------------------------------------------------------------------

class TagSimulator:
    def __init__(self, port: str, slot: SlotNumber):
        self.port = port
        self.slot = slot
        self.device = ChameleonCom()
        self.cmd: ChameleonCMD | None = None
        self._was_reader_mode: bool = False
        self._was_active_slot: SlotNumber = SlotNumber.SLOT_1
        self._active = False

    def connect(self):
        print(f"\nVerbinde mit {self.port} ...")
        self.device.open(self.port)
        self.cmd = ChameleonCMD(self.device)
        self._was_reader_mode = self.cmd.is_device_reader_mode()
        self._was_active_slot = SlotNumber.from_fw(self.cmd.get_active_slot())
        print_status(f"Verbunden (Gerät war im {'Reader'if self._was_reader_mode else 'Emulator'}-Modus)")

    def disconnect(self):
        if self.device:
            try:
                self.device.close()
            except Exception:
                pass

    def setup_hf_tag(self, cfg: dict, uid: bytes):
        """Konfiguriert einen HF-Tag (Mifare / NTAG)."""
        # Reader-Modus → dann wieder Emulator-Modus ist zwingend nötig:
        # tag_emulation_sense_run() (NFC-Sensing einschalten) wird nur in
        # tag_mode_enter() aufgerufen, und tag_mode_enter() ist ein No-Op wenn
        # das Gerät bereits im Emulator-Modus ist. Wir müssen also den Übergang
        # READER → TAG erzwingen damit NFC-Sensing für den aktivierten Slot
        # tatsächlich eingeschaltet wird.
        self.cmd.set_device_reader_mode(True)
        time.sleep(0.3)

        self.cmd.set_active_slot(self.slot)
        self.cmd.set_slot_tag_type(self.slot, cfg["type"])
        try:
            # 15s Timeout statt Standard-3s: FDS-Schreibvorgänge (inkl. GC) können
            # bei vollem Flash deutlich länger als 3s dauern. Ein vorzeitiger Python-Timeout
            # während der Gerät noch schreibt führt dazu, dass nachfolgende Befehle auf ein
            # blockiertes Gerät treffen → Slot-Konfiguration inkonsistent → Tag nicht erkannt.
            slot_data = struct.pack('!BH', SlotNumber.to_fw(self.slot), int(cfg["type"]))
            resp = self.cmd.device.send_cmd_sync(
                Command.SET_SLOT_DATA_DEFAULT, slot_data, timeout=15
            )
            if resp.status == Status.NOT_IMPLEMENTED:
                print_status("Blockdaten-Reset übersprungen (FDS voll) – vorhandene Daten bleiben", ok=False)
            elif resp.status != Status.SUCCESS:
                print_status(f"Blockdaten-Reset Fehler: status=0x{resp.status:02x}", ok=False)
        except TimeoutError:
            print_status("Blockdaten-Reset Timeout nach 15s – Gerät möglicherweise blockiert", ok=False)
        except Exception as e:
            print_status(f"Blockdaten-Reset übersprungen ({e}) – vorhandene Daten bleiben", ok=False)
        self.cmd.set_slot_enable(self.slot, TagSenseType.HF, True)
        # LF für diesen Slot deaktivieren: verhindert Dual-Frequency-Modus (LED rot).
        # Dual-Frequency bedeutet HF+LF-Sensing gleichzeitig → mehr CPU-Last →
        # höhere Wahrscheinlichkeit, das HF-Timing-Fenster (Mifare Auth ≤600 µs) zu verpassen.
        # Sicher, weil HF gerade aktiviert wurde → is_slot_enabled(HF)=true →
        # der automatische Slot-Wechsel in cmd_processor_set_slot_enable wird NICHT ausgelöst.
        self.cmd.set_slot_enable(self.slot, TagSenseType.LF, False)

        # UID + Block 0 MÜSSEN im Reader-Modus gesetzt werden, BEVOR wir in den
        # Emulator-Modus wechseln. set_device_reader_mode(False) startet NFC-
        # Sensing sofort → ab dann antwortet das Gerät auf Reader-Anfragen.
        # Wenn die UID erst danach gesetzt wird, sieht der Reader die Default-UID
        # (DEADBEEF / EFBEADDE in Little-Endian).

        # Anti-Kollisions-Daten: UID für ISO 14443-3A Anti-Collision setzen.
        # Funktioniert auch im Reader-Modus, da es nur RAM-Strukturen patcht.
        ac = self.cmd.hf14a_get_anti_coll_data()
        atqa = bytes(ac["atqa"])
        sak  = bytes(ac["sak"])
        self.cmd.hf14a_set_anti_coll_data(uid=uid, atqa=atqa, sak=sak, ats=b"")

        # Block 0 der Mifare-Classic-Daten aktualisieren: SET_SLOT_DATA_DEFAULT
        # lädt die Default-UID (DEADBEEF) in Block 0. Viele Reader lesen nach
        # Authentifizierung Block 0 und verwenden die UID daraus – nicht die
        # Anti-Kollisions-UID. Ohne diesen Schritt zeigt der Reader DEADBEEF
        # (bzw. EFBEADDE in umgekehrter Byte-Reihenfolge).
        if len(uid) == 4:
            bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
            block0 = uid + bytes([bcc]) + b'\x00' * 11
            self.cmd.mf1_write_emu_block_data(0, block0)
        elif len(uid) == 7:
            bcc0 = 0x88 ^ uid[0] ^ uid[1] ^ uid[2]
            block0 = bytes([uid[0], uid[1], uid[2], bcc0,
                            uid[3], uid[4], uid[5], uid[6],
                            uid[3] ^ uid[4] ^ uid[5] ^ uid[6],
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            self.cmd.mf1_write_emu_block_data(0, block0)

        # In Flash speichern, noch im Reader-Modus: slot_data_config_save ruft
        # tag_emulation_save_data() auf, das die aktualisierten Anti-Coll-Daten
        # (UID=uid) und Block-Daten aus dem RAM in den Flash schreibt.
        self.cmd.slot_data_config_save()

        # JETZT in Emulator-Modus wechseln: tag_mode_enter() läuft vollständig
        # (da wir aus Reader-Modus kommen) → ruft tag_emulation_sense_run() →
        # NFC-Sensing wird für den jetzt aktivierten Slot eingeschaltet.
        # Die korrekte UID ist bereits in RAM + Flash → Reader sieht sofort 99999999.
        self.cmd.set_device_reader_mode(False)
        #logger.info(f"In Emulator-Modus gewechselt – NFC-Sensing für den Slot ist jetzt aktiv at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())}", also_console=True)
        time.sleep(0.3)

        rb = self.cmd.hf14a_get_anti_coll_data()
        actual = bytes(rb["uid"]).hex().upper()
        if actual == uid.hex().upper():
            print_status(
                f"Verifiziert – UID={actual}  "
                f"ATQA={bytes(rb['atqa']).hex().upper()}  "
                f"SAK={bytes(rb['sak']).hex().upper()}"
            )
        else:
            print_status(f"UID-Mismatch! Erwartet {uid.hex().upper()}, Gerät={actual}", ok=False)

    def setup_lf_tag(self, cfg: dict, uid: bytes):
        """Konfiguriert einen LF-Tag (EM410x)."""
        self.cmd.set_device_reader_mode(True)
        time.sleep(0.3)

        self.cmd.set_active_slot(self.slot)
        self.cmd.set_slot_tag_type(self.slot, cfg["type"])
        self.cmd.em410x_set_emu_id(uid)
        self.cmd.set_slot_enable(self.slot, TagSenseType.LF, True)

        self.cmd.set_device_reader_mode(False)
        time.sleep(0.3)

        self.cmd.slot_data_config_save()
        print_status(f"ID={uid.hex().upper()}  Slot {self.slot.value} → {cfg['name']}")

    def restore(self, sense: TagSenseType):
        """Deaktiviert den simulierten Slot und stellt den Gerätezustand wieder her."""
        if self.cmd is None:
            return
        try:
            # Reader-Modus ZUERST: reader_mode_enter() → tag_emulation_sense_end() → NFC-Hardware sofort aus.
            # Danach: set_slot_enable(..., False) triggert in der Firmware change_slot_auto() →
            # tag_emulation_change_slot(slot_neu, sense_disable = (mode != READER)).
            # Da wir jetzt im Reader-Modus sind, ist sense_disable=false →
            # tag_emulation_sense_run() wird NICHT aufgerufen → Slot 2 emuliert nicht.
            self.cmd.set_device_reader_mode(True)
            time.sleep(0.2)

            # Slot deaktivieren (auto-Slot-Wechsel passiert, aber NFC bleibt aus).
            self.cmd.set_slot_enable(self.slot, sense, False)

            # Originalen aktiven Slot wiederherstellen: verhindert, dass der
            # auto-Slot-Wechsel den falschen Slot beim nächsten Emulator-Start aktiviert.
            self.cmd.set_active_slot(self._was_active_slot)

            self.cmd.slot_data_config_save()
            print_status(f"Slot {self.slot.value} deaktiviert und in Flash gespeichert")

            if not self._was_reader_mode:
                # Zurück in Emulator-Modus: tag_mode_enter() → sense_run() mit
                # _was_active_slot (= ursprünglicher Slot, jetzt deaktiviert) → kein NFC.
                self.cmd.set_device_reader_mode(False)
                print_status("Emulator-Modus wiederhergestellt")
            else:
                print_status("Reader-Modus beibehalten")
        except Exception as e:
            print_status(f"Warnung beim Wiederherstellen: {e}", ok=False)

    def device_reset(self):
        """Startet das Gerät neu (SOFT_RESET = delayed_reset ohne fds_wipe).
        Setzt den NFCT-Peripheral zurück ohne FDS-Daten zu löschen.
        restore() hat den Slot bereits deaktiviert und in FDS gespeichert →
        nach dem Neustart emuliert das Gerät nichts."""
        if self.cmd is None:
            return
        try:
            # SOFT_RESET (Cmd 1022): nur delayed_reset(50ms), kein fds_wipe.
            # FDS bleibt erhalten → Gerät bootet mit dem von restore() gespeicherten
            # Zustand (Slot deaktiviert) → keine unerwünschte Emulation nach dem Neustart.
            self.cmd.device.send_cmd_sync(Command.SOFT_RESET, timeout=5)
            print_status("Gerät wird neugestartet (NFCT-Reset) – FDS-Daten bleiben erhalten")
        except Exception:
            pass
        # Verbindung JETZT schliessen: setzt event_closing, bevor der serielle Port
        # durch den MCU-Neustart (50ms Delay in Firmware) wegbricht.
        # Dadurch unterdrückt thread_data_receive die "Serial Error"-Meldung.
        self.device.close()
        time.sleep(2.5)  # Auf Neustart + USB-Re-Enumeration warten (nRF52840 braucht ~2s)

    def wait(self, duration: float):
        """Wartet für die angegebene Dauer mit Fortschrittsanzeige."""
        self._active = True
        if duration <= 0:
            # print("\n  Tag ist aktiv. Drücke Strg+C zum Beenden.\n")
            while self._active:
                time.sleep(0.5)
        else:
            print(f"\n  Tag ist aktiv für {format_duration(duration)}. Drücke Strg+C zum vorzeitigen Beenden.\n")
            end_time = time.monotonic() + duration
            while self._active:
                remaining = end_time - time.monotonic()
                if remaining <= 0:
                    break
                bar_total = 40
                elapsed = duration - remaining
                filled = int(bar_total * elapsed / duration)
                bar = "=" * filled + "-" * (bar_total - filled)
                # print(
                #     f"\r  [{bar}] {remaining:6.1f}s verbleibend  ",
                #     end="",
                #     flush=True,
                # )
                time.sleep(0.2)
            # print(f"\r  [{'=' * 40}]   0.0s verbleibend  ")

    def stop(self):
        self._active = False


# ---------------------------------------------------------------------------
# Argument-Parser
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Robot Framework Library
# ---------------------------------------------------------------------------

class tag_simulator:
    """Robot Framework keyword library for ChameleonUltra tag simulation.

    Usage in .robot / .resource files::

        Library    path/to/tag_simulator.py

        *** Test Cases ***
        Simulate A Tag
            Simulate Mifare Classic Chameleon    uuid=DEADBEEF    zeitdauer=30
    """

    ROBOT_LIBRARY_SCOPE = 'GLOBAL'

    def _log(self, msg, level='INFO'):
        if ROBOT_AVAILABLE and rf_logger:
            rf_logger.info(msg) if level == 'INFO' else rf_logger.console(msg)
        else:
            print(msg)

    @keyword("Simulate Mifare Classic Chameleon")
    def simulate_tag(self, uuid, zeitdauer=2000, tag_type='mf1k', reset=True,
                     port=None, slot=1, swap_uid_bytes=True,
                     on_emulation_start=None):
        """Simuliert ein RFID-Tag für die angegebene Dauer.

        Args:
            uuid (str):       Tag-ID als Hex-String (z.B. ``DEADBEEF``).
            zeitdauer (int|float): Dauer der Simulation in Millisekunden (0 = unbegrenzt, default 2000).
            tag_type (str):   Tag-Typ (default ``mf1k``). Erlaubt: mf1k, mf4k,
                              mfmini, ntag213, ntag215, ntag216, em410x.
            reset (bool):     SOFT_RESET nach Simulation (default ``True``).
            port (str|None):  Serieller Port. ``None`` = automatische Erkennung.
            slot (int):       Geräte-Slot 1–8 (default ``1``).
            swap_uid_bytes (bool): UID-Bytes vor dem Schreiben umkehren (default ``False``).
                              Setze auf ``True`` wenn der Reader die UID in umgekehrter
                              Byte-Reihenfolge (Little-Endian) anzeigt.

        Returns:
            bool: ``True`` wenn Simulation erfolgreich.

        Examples:
            | Simulate Mifare Classic Chameleon | uuid=DEADBEEF | zeitdauer=2000 |
            | Simulate Mifare Classic Chameleon | uuid=AABBCCDDEE | zeitdauer=5000 | tag_type=em410x | reset=${FALSE} |
            | Simulate Mifare Classic Chameleon | uuid=12345678 | swap_uid_bytes=${TRUE} |
        """
        # --- Parameter normalisieren ---
        zeitdauer = float(zeitdauer) / 1000.0  # ms → s
        slot = int(slot)
        if isinstance(reset, str):
            reset = reset.lower() not in ('false', '0', 'no', 'off')

        tag_type = str(tag_type).lower()
        if tag_type not in TAG_CONFIGS:
            raise ValueError(
                f"Unbekannter Tag-Typ '{tag_type}'. "
                f"Erlaubt: {', '.join(TAG_CONFIGS.keys())}"
            )
        cfg = TAG_CONFIGS[tag_type]

        logger.console(uuid)
        uid = parse_hex_id(uuid, cfg['uid_lengths'])
        # uid = bytes.fromhex(uuid)
        if isinstance(swap_uid_bytes, str):
            swap_uid_bytes = swap_uid_bytes.lower() not in ('false', '0', 'no', 'off')
        if swap_uid_bytes:
            uid = uid[::-1]
        logger.console(f"UID (parsed): {uid.hex().upper()}")

        try:
            slot_enum = SlotNumber(slot)
        except ValueError:
            raise ValueError(f"Ungültiger Slot: {slot}. Erlaubt: 1–8.")

        # --- Port ermitteln ---
        if port is None:
            port = '/dev/ttyACM0'  # auto_detect_port()
            if port is None:
                raise RuntimeError(
                    "ChameleonUltra nicht gefunden. "
                    "Bitte 'port' angeben oder Gerät per USB verbinden."
                )
            self._log(f"Gerät automatisch erkannt: {port}")

        self._log(
            f"Simulate Tag: type={cfg['name']}  uid={uid.hex().upper()}  "
            f"slot={slot}  dauer={zeitdauer}s  reset={reset}  port={port}"
        )

        sim = TagSimulator(port=port, slot=slot_enum)
        try:
            # Retry connect+setup: after a previous SOFT_RESET the USB port
            # may not be fully re-enumerated yet (nRF52840 needs ~2s).
            last_err = None
            for attempt in range(3):
                try:
                    sim = TagSimulator(port=port, slot=slot_enum)
                    sim.connect()
                    if cfg['sense'] == TagSenseType.HF:
                        sim.setup_hf_tag(cfg, uid)
                    else:
                        sim.setup_lf_tag(cfg, uid)
                    last_err = None
                    break
                except (NotOpenException, OpenFailException, TimeoutError) as e:
                    last_err = e
                    self._log(f"Connect/setup attempt {attempt + 1}/3 failed: {e}")
                    try:
                        sim.disconnect()
                    except Exception:
                        pass
                    if attempt < 2:
                        # Re-detect port (may have changed after reboot)
                        time.sleep(2.0)
                        new_port = auto_detect_port()
                        if new_port:
                            port = new_port
            if last_err is not None:
                raise last_err



            # --- USB-Verbindung während Emulation schliessen ---
            # Der nRF52840 teilt sich USB-CDC und NFCT auf demselben CPU-Kern
            # mit gleicher Interrupt-Priorität (beide IRQ-Prio 6).
            # USB-CDC IN-Transfers (vom Host-Kernel-Treiber) können die NFCT-
            # Interrupt-Verarbeitung unterbrechen/verzögern → Mifare Auth-
            # Timing-Fenster (≤600 µs) wird verpasst → Reader verliert Tag.
            #
            # Lösung: Serielle Verbindung komplett schliessen → alle USB-CDC-
            # Threads stoppen → kein USB-Traffic → NFCT hat volle CPU-Priorität.
            # Die NFC-Emulation läuft im NFCT-Peripheral autonom weiter.
            emulation_port = sim.port
            sim.device.close()
            self._log("USB-Verbindung geschlossen (NFC-Emulation läuft autonom)")

            self._log("Simulation läuft …")
            sim.wait(zeitdauer)
            
         

            # --- USB-Verbindung wiederherstellen für Cleanup ---
            # Port könnte sich nach USB-Disconnect/Reconnect ändern.
            reconnect_port = auto_detect_port() or emulation_port
            sim.device.open(reconnect_port)
            sim.cmd = ChameleonCMD(sim.device)
            self._log(f"USB-Verbindung wiederhergestellt ({reconnect_port})")

        except Exception as exc:
            self._log(f"Fehler während Simulation: {exc}")
            raise
        finally:
            if on_emulation_start is not None:
                on_emulation_start()
            sim.restore(cfg['sense'])

            if reset:
                self._log("Starte Gerät neu (NFCT-Reset) …")
                sim.device_reset()
            sim.disconnect()
            self._log("Simulation beendet.")

        return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ChameleonUltra Tag Simulator – simuliert ein RFID-Tag für einen Reader-Test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--port", "-p",
        metavar="PORT",
        help="Serieller Port (z.B. COM3, /dev/ttyACM0). Wird automatisch erkannt, falls nicht angegeben.",
    )
    parser.add_argument(
        "--type", "-t",
        metavar="TYP",
        required=True,
        choices=TAG_CONFIGS.keys(),
        help=f"Tag-Typ: {', '.join(TAG_CONFIGS.keys())}",
    )
    parser.add_argument(
        "--id", "-i",
        metavar="HEX",
        required=True,
        help=(
            "Tag-ID als Hex-Zeichenkette (ohne 0x-Präfix). "
            "mf1k/mf4k/mfmini: 4 oder 7 Byte | ntag*: 7 Byte | em410x: 5 Byte. "
            "Beispiel: DEADBEEF oder AABBCCDDEE"
        ),
    )
    parser.add_argument(
        "--duration", "-d",
        metavar="SEKUNDEN",
        type=float,
        default=30,
        help="Aktive Dauer in Sekunden (0 = unbegrenzt bis Strg+C, Standard: 30).",
    )
    parser.add_argument(
        "--slot", "-s",
        metavar="SLOT",
        type=int,
        default=1,
        choices=range(1, 9),
        help="Geräte-Slot (1–8, Standard: 1).",
    )
    parser.add_argument(
        "--reset", "-r",
        action="store_true",
        default=False,
        help=(
            "Gerät nach der Simulation per SOFT_RESET neu starten. "
            "Setzt den NFCT-Peripheral zurück und behebt das kumulative Firmware-Bug-Problem "
            "das nach ~3 Runs auftritt. FDS-Daten bleiben erhalten. "
            "Erfordert Firmware mit SOFT_RESET-Befehl (Cmd 1022)."
        ),
    )
    return parser


# ---------------------------------------------------------------------------
# Einstiegspunkt
# ---------------------------------------------------------------------------

def main():
    parser = build_parser()
    args = parser.parse_args()

    cfg = TAG_CONFIGS[args.type]

    # Tag-ID validieren
    try:
        uid = parse_hex_id(args.id, cfg["uid_lengths"])
    except ValueError as e:
        parser.error(str(e))
        return

    # Slot-Nummer konvertieren
    try:
        slot = SlotNumber(args.slot)
    except ValueError:
        parser.error(f"Ungültiger Slot: {args.slot}. Erlaubt: 1–8.")
        return

    # Port ermitteln
    port = args.port
    if port is None:
        port = auto_detect_port()
        if port is None:
            print(
                "Fehler: ChameleonUltra nicht gefunden. "
                "Bitte --port angeben oder Gerät per USB verbinden."
            )
            sys.exit(1)
        print(f"Gerät automatisch erkannt: {port}")

    # Zusammenfassung ausgeben
    print("\n" + "=" * 55)
    print("  ChameleonUltra Tag Simulator")
    print("=" * 55)
    print(f"  Tag-Typ  : {cfg['name']}")
    print(f"  Tag-ID   : {uid.hex().upper()}")
    print(f"  Slot     : {args.slot}")
    dur_str = format_duration(args.duration) if args.duration > 0 else "unbegrenzt (Strg+C)"
    print(f"  Dauer    : {dur_str}")
    print(f"  Port     : {port}")
    print(f"  Reset    : {'ja (SOFT_RESET nach Simulation)' if args.reset else 'nein'}")
    print("=" * 55)

    sim = TagSimulator(port=port, slot=slot)

    # Signal-Handler für sauberes Beenden
    def on_interrupt(sig, frame):
        print("\n\n  Unterbrochen – beende Simulation ...")
        sim.stop()

    signal.signal(signal.SIGINT, on_interrupt)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, on_interrupt)

    try:
        sim.connect()

        print("\nKonfiguriere Tag ...")
        if cfg["sense"] == TagSenseType.HF:
            sim.setup_hf_tag(cfg, uid)
        else:
            sim.setup_lf_tag(cfg, uid)

        # USB-Polling pausieren: thread_data_receive blockiert nun für die gesamte
        # Simulationsdauer in einem einzigen read() statt 10x/Sekunde USB-Interrupts
        # auf dem nRF52840 auszulösen. Sobald restore()-Antworten eintreffen,
        # kehrt read() sofort zurück (Daten vorhanden → kein Warten nötig).
        wait_timeout = (args.duration + 30) if args.duration > 0 else 3600
        try:
            sim.device.transport.timeout = wait_timeout
        except Exception:
            pass

        print("\nSimulation läuft ...")
        sim.wait(args.duration)

    except Exception as e:
        print(f"\nFehler: {e}")
    finally:
        # Normalen Timeout wiederherstellen damit restore()-Kommandos schnell
        # verarbeitet werden können.
        try:
            sim.device.transport.timeout = 0.1
        except Exception:
            pass

        print("\nStelle Gerätezustand wieder her ...")
        sim.restore(cfg["sense"])
        if args.reset:
            print("\nStarte Gerät neu (NFCT-Reset) ...")
            sim.device_reset()
        sim.disconnect()
        print("\nSimulation beendet.")


if __name__ == "__main__":
    main()
