import time
import signal
import argparse
import sqlite3
import json
import os

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone

from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt, RadioTap


running = True
stats = Counter()
CURRENT_INTERFACE = "wlan1"

WINDOW_SECONDS = 5

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATABASE_PATH = PROJECT_ROOT / "logs" / "edgesentinel.db"
STATUS_PATH = PROJECT_ROOT / "logs" / "wireless_capture_status.json"
capture_started_at = None
current_frequency = None

# Keyed by window, frequency, category, subtype, BSSID and SSID.
aggregates = defaultdict(lambda: {
    "count": 0,
    "rssi_sum": 0,
    "rssi_count": 0,
    "min_rssi": None,
    "max_rssi": None
})


def update_capture_status(is_running):
    """Atomically publish wireless capture health for the dashboard."""
    STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)

    status = {
        "capture_running": bool(is_running),
        "interface": CURRENT_INTERFACE,
        "pid": os.getpid(),
        "frames_captured": int(stats["total"]),
        "frequency_mhz": current_frequency,
        "started_at": capture_started_at,
        "updated_at": datetime.now(timezone.utc).isoformat()
    }

    temporary_path = STATUS_PATH.with_suffix(".tmp")
    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(status, file, indent=4)
        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary_path, STATUS_PATH)


def stop_capture(signum, frame):
    global running, capture_started_at, CURRENT_INTERFACE
    running = False


def extract_ssid(packet):
    # Collect SSIDs from beacons only.
    # Do not collect client probe-request SSIDs.
    if not packet.haslayer(Dot11Beacon):
        return ""

    element = packet.getlayer(Dot11Elt)

    while element:
        if element.ID == 0:
            return element.info.decode(
                "utf-8", errors="replace"
            )

        element = element.payload.getlayer(Dot11Elt)

    return ""


def get_bssid(dot11):
    frame_type = dot11.type
    subtype = dot11.subtype

    # Management frames: addr3 normally identifies the BSSID.
    # Probe requests are excluded because addr3 can be broadcast.
    if frame_type == 0:
        if subtype == 4:
            return None

        address = dot11.addr3

        if address and not (int(address.split(":")[0], 16) & 1):
            return address

        return None

    # Control frames do not have a generally reliable BSSID.
    if frame_type != 2:
        return None

    # Data frames: derive BSSID from DS direction flags.
    flags = int(dot11.FCfield)

    to_ds = bool(flags & 0x01)
    from_ds = bool(flags & 0x02)

    if not to_ds and not from_ds:
        return dot11.addr3

    if to_ds and not from_ds:
        return dot11.addr1

    if from_ds and not to_ds:
        return dot11.addr2

    # WDS frames: no single BSSID can be inferred.
    return None


def get_window_start(timestamp):
    window_epoch = int(timestamp // WINDOW_SECONDS) * WINDOW_SECONDS

    return (
        window_epoch,
        datetime.fromtimestamp(
            window_epoch,
            timezone.utc
        ).isoformat()
    )


def flush_aggregates(connection, force=False):

    current_time = time.time()

    ready_keys = []

    for key in aggregates:
        window_epoch = key[0]

        if force or window_epoch + WINDOW_SECONDS <= current_time:
            ready_keys.append(key)

    if not ready_keys:
        return

    rows = []

    for key in ready_keys:

        window_epoch, window_start, frequency, category, subtype, bssid, ssid = key

        data = aggregates[key]

        average_rssi = None

        if data["rssi_count"] > 0:
            average_rssi = data["rssi_sum"] / data["rssi_count"]

        rows.append((
            window_start,
            frequency,
            category,
            subtype,
            bssid,
            ssid,
            data["count"],
            average_rssi,
            data["min_rssi"],
            data["max_rssi"]
        ))

    connection.executemany("""
        INSERT INTO wireless_observations (
            window_start,
            frequency_mhz,
            frame_category,
            subtype,
            bssid,
            ssid,
            frame_count,
            avg_rssi,
            min_rssi,
            max_rssi
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        ON CONFLICT (
            window_start,
            frequency_mhz,
            frame_category,
            subtype,
            bssid,
            ssid
        )
        DO UPDATE SET

            avg_rssi = CASE
                WHEN excluded.avg_rssi IS NULL
                THEN wireless_observations.avg_rssi

                WHEN wireless_observations.avg_rssi IS NULL
                THEN excluded.avg_rssi

                ELSE (
                    wireless_observations.avg_rssi
                    * wireless_observations.frame_count
                    + excluded.avg_rssi * excluded.frame_count
                ) / (
                    wireless_observations.frame_count
                    + excluded.frame_count
                )
            END,

            frame_count =
                wireless_observations.frame_count
                + excluded.frame_count,

            min_rssi = CASE
                WHEN excluded.min_rssi IS NULL
                THEN wireless_observations.min_rssi

                WHEN wireless_observations.min_rssi IS NULL
                THEN excluded.min_rssi

                ELSE MIN(
                    wireless_observations.min_rssi,
                    excluded.min_rssi
                )
            END,

            max_rssi = CASE
                WHEN excluded.max_rssi IS NULL
                THEN wireless_observations.max_rssi

                WHEN wireless_observations.max_rssi IS NULL
                THEN excluded.max_rssi

                ELSE MAX(
                    wireless_observations.max_rssi,
                    excluded.max_rssi
                )
            END

    """, rows)

    connection.commit()

    for key in ready_keys:
        del aggregates[key]

    print(
        f"[DATABASE] Saved {len(rows)} aggregated observations."
    )


def process_packet(packet):
    global current_frequency

    if not packet.haslayer(Dot11):
        return

    dot11 = packet[Dot11]

    frame_type = dot11.type
    subtype = dot11.subtype

    if frame_type == 0:
        category = "MANAGEMENT"

    elif frame_type == 1:
        category = "CONTROL"

    elif frame_type == 2:
        category = "DATA"

    else:
        category = "OTHER"

    rssi = None
    frequency = 0

    if packet.haslayer(RadioTap):

        radio = packet[RadioTap]

        rssi = getattr(radio, "dBm_AntSignal", None)

        frequency = getattr(
            radio,
            "ChannelFrequency",
            0
        ) or 0

    if frequency:
        current_frequency = frequency

    bssid = get_bssid(dot11)
    ssid = extract_ssid(packet)

    timestamp_epoch = time.time()

    window_epoch, window_start = get_window_start(
        timestamp_epoch
    )

    key = (
        window_epoch,
        window_start,
        frequency,
        category,
        subtype,
        bssid or "",
        ssid or ""
    )

    data = aggregates[key]

    data["count"] += 1

    if isinstance(rssi, (int, float)):

        data["rssi_sum"] += rssi
        data["rssi_count"] += 1

        if data["min_rssi"] is None:
            data["min_rssi"] = rssi
        else:
            data["min_rssi"] = min(
                data["min_rssi"], rssi
            )

        if data["max_rssi"] is None:
            data["max_rssi"] = rssi
        else:
            data["max_rssi"] = max(
                data["max_rssi"], rssi
            )

    stats["total"] += 1
    stats[category] += 1

    if frequency:
        stats[f"frequency_{frequency}"] += 1

    if category == "MANAGEMENT" and subtype == 8:
        stats["beacons"] += 1

    if category == "MANAGEMENT" and subtype == 4:
        stats["probe_requests"] += 1

    timestamp = datetime.now(timezone.utc).isoformat()

    print(
        f"[{timestamp}] "
        f"TYPE={category} "
        f"SUBTYPE={subtype} "
        f"BSSID={bssid} "
        f"SRC={dot11.addr2} "
        f"DST={dot11.addr1} "
        f"RSSI={rssi} "
        f"FREQ={frequency} "
        f"SSID={ssid!r}"
    )


def main():

    global running, capture_started_at, CURRENT_INTERFACE

    parser = argparse.ArgumentParser(
        description="EdgeSentinel passive wireless metadata monitor"
    )

    parser.add_argument(
        "--interface",
        default="wlan1"
    )

    args = parser.parse_args()
    CURRENT_INTERFACE = args.interface

    signal.signal(signal.SIGINT, stop_capture)
    signal.signal(signal.SIGTERM, stop_capture)

    connection = None
    capture_started_at = datetime.now(timezone.utc).isoformat()

    print("=" * 60)
    print("EdgeSentinel Wireless Monitor")
    print("=" * 60)
    print(f"Interface: {args.interface}")
    print(f"Database: {DATABASE_PATH}")
    print("Aggregation window: 5 seconds")
    print("Mode: Passive metadata collection")
    print("Press CTRL+C to stop.")
    print("=" * 60)

    try:

        connection = sqlite3.connect(
            DATABASE_PATH,
            timeout=10
        )

        connection.execute("PRAGMA busy_timeout = 10000")
        update_capture_status(True)

        while running:

            sniff(
                iface=args.interface,
                prn=process_packet,
                store=False,
                timeout=1
            )

            flush_aggregates(connection)
            update_capture_status(True)

    except OSError as error:
        print(f"Capture error: {error}")

    except sqlite3.Error as error:
        print(f"Database error: {error}")

    finally:

        print("\nStopping wireless capture...")
        try:
            update_capture_status(False)
        except OSError as error:
            print(f"Could not write wireless status: {error}")

        if connection:

            try:
                flush_aggregates(
                    connection,
                    force=True
                )

            except sqlite3.Error as error:
                print(f"Final database flush error: {error}")

            connection.close()

        print("\nWireless capture summary:")

        for key, value in stats.items():
            print(f"{key}: {value}")

        print("\nDatabase connection closed.")


if __name__ == "__main__":
    main()
