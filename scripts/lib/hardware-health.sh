#!/usr/bin/env bash
# Hardware health on bare-metal nodes, sourced by scripts/configure-node-security.sh.
# node-exporter already reads software RAID (mdadm), memory ECC (EDAC) and sensor
# temperatures (hwmon); this adds disk SMART health, NVMe wear and BMC sensors
# (IPMI or Redfish) through the textfile collector. Virtual machines have no physical disks
# to read: they get nothing, and a previous install is removed. Alert rules: k8s/files/prometheus/rules.yaml.

configure_hardware_health() {
  if systemd-detect-virt --vm --quiet; then
    if [[ -e /etc/systemd/system/swirl-cloud-smart-metrics.timer ]]; then
      sudo systemctl disable --now swirl-cloud-smart-metrics.timer >/dev/null 2>&1 || true
      sudo rm -f /etc/systemd/system/swirl-cloud-smart-metrics.{service,timer} /usr/local/sbin/swirl-cloud-smart-metrics \
        /var/lib/node_exporter/textfile_collector/swirl_cloud_smart.prom /etc/modules-load.d/swirl-cloud-ipmi.conf
      sudo systemctl daemon-reload
    fi
    return 0
  fi
  if ! command -v smartctl >/dev/null 2>&1; then
    apt_update
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends smartmontools >/dev/null
  fi
  # A BMC appears as an IPMI device once its drivers load; without one they fail.
  sudo modprobe -q ipmi_devintf >/dev/null 2>&1 || true
  sudo modprobe -q ipmi_si >/dev/null 2>&1 || true
  if [[ -e /dev/ipmi0 || -e /dev/ipmi/0 || -e /dev/ipmidev/0 ]]; then
    printf 'ipmi_devintf\nipmi_si\n' | write_root_file /etc/modules-load.d/swirl-cloud-ipmi.conf
    if ! command -v ipmitool >/dev/null 2>&1; then
      apt_update
      sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ipmitool >/dev/null
    fi
  fi
  write_root_file /usr/local/sbin/swirl-cloud-smart-metrics 0755 <<'EOF'
#!/usr/bin/env python3
# Managed by scripts/configure-node-security.sh
"""Write SMART health, NVMe wear and reallocated sectors of every local disk, and the BMC's
threshold sensors (IPMI or Redfish), for node-exporter. A disk smartctl cannot read is
reported as unreadable, never as healthy; so is a BMC ipmitool or Redfish cannot read.
iSCSI disks, such as Longhorn volumes, have no hardware behind them and are left out."""
import base64
import json
import math
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

METRICS = "/var/lib/node_exporter/textfile_collector/swirl_cloud_smart.prom"
IPMI_DEVICES = ("/dev/ipmi0", "/dev/ipmi/0", "/dev/ipmidev/0")
REDFISH_CONFIG = "/etc/swirl-cloud/redfish.env"
SYS_BLOCK = "/sys/block"
BMC_STATUS = {"ok": 0, "nc": 1, "cr": 2, "nr": 3}  # ipmitool's threshold states.
REDFISH_HEALTH = {"ok": 0, "warning": 1, "critical": 2}  # DMTF Redfish Status.Health.
FAMILIES = {
    "swirl_cloud_smart_read_ok": "Whether smartctl returned this disk's health.",
    "swirl_cloud_smart_healthy": "Whether the disk's SMART overall health self-assessment passed.",
    "swirl_cloud_nvme_percentage_used": "NVMe endurance used, in percent of the rated life.",
    "swirl_cloud_smart_reallocated_sectors": "Reallocated sector count (ATA attribute 5).",
}
BMC_FAMILIES = (  # Name, description and the sensor tuple's column.
    ("swirl_cloud_bmc_sensor_value", "BMC sensor reading, in the unit label's unit.", 1),
    ("swirl_cloud_bmc_sensor_status", "BMC sensor state: 0 ok, 1 non-critical, 2 critical, 3 non-recoverable.", 2),
)


def smartctl(*args):
    result = subprocess.run(["smartctl", "--json", *args], capture_output=True, text=True, timeout=120)
    try:
        return json.loads(result.stdout)
    except ValueError:
        return {}


def network_disk(name, sys_block=SYS_BLOCK):
    """An iSCSI disk sits under its session in sysfs; smartctl lists it as a plain SCSI disk."""
    return re.search(r"/session[0-9]+/", os.path.realpath(os.path.join(sys_block, os.path.basename(name)))) is not None


def disk_metrics(name, kind):
    data = smartctl("-H", "-A", "-d", kind, name)
    labels = f'device="{re.sub(r"[^A-Za-z0-9/_.-]", "_", name)}"'
    passed = data.get("smart_status", {}).get("passed")
    samples = {"swirl_cloud_smart_read_ok": 1 if isinstance(passed, bool) else 0}
    if isinstance(passed, bool):
        samples["swirl_cloud_smart_healthy"] = int(passed)
    used = data.get("nvme_smart_health_information_log", {}).get("percentage_used")
    if isinstance(used, (int, float)):
        samples["swirl_cloud_nvme_percentage_used"] = used
    for attribute in data.get("ata_smart_attributes", {}).get("table", []):
        if attribute.get("id") == 5 and isinstance(attribute.get("raw", {}).get("value"), int):
            samples["swirl_cloud_smart_reallocated_sectors"] = attribute["raw"]["value"]
    return labels, samples


def label(value):
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _unique_name(raw, seen):
    name, count = raw, 2
    while name in seen:  # A repeated series would reject the whole file.
        name, count = f"{raw} #{count}", count + 1
    seen.add(name)
    return name


def _load_redfish_env(path):
    if not path or os.path.islink(path) or not os.path.isfile(path):
        return None
    cfg = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            cfg[key.strip()] = value.strip().strip('"').strip("'")
    return cfg if cfg.get("REDFISH_ENDPOINT") else None


def redfish_sensors(config_path):
    """Read Thermal and Power sensors from a Redfish-only BMC when configured."""
    cfg = _load_redfish_env(config_path)
    if not cfg:
        return None
    endpoint = cfg["REDFISH_ENDPOINT"].rstrip("/")
    parsed = urllib.parse.urlparse(endpoint)
    is_loopback = parsed.hostname in ("127.0.0.1", "::1", "localhost")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback):
        return False, []
    context = None
    if parsed.scheme == "https":
        if cfg.get("REDFISH_INSECURE_SKIP_VERIFY", "").lower() == "true":
            context = ssl._create_unverified_context()  # noqa: S323  # explicit operator opt-in for factory self-signed BMCs
        elif cfg.get("REDFISH_CA_FILE"):
            if os.path.islink(cfg["REDFISH_CA_FILE"]):
                return False, []
            context = ssl.create_default_context(cafile=cfg["REDFISH_CA_FILE"])
        else:
            context = ssl.create_default_context()
    headers = {"Accept": "application/json", "User-Agent": "swirl-cloud-smart-metrics"}
    if cfg.get("REDFISH_USERNAME"):
        raw = f"{cfg['REDFISH_USERNAME']}:{cfg.get('REDFISH_PASSWORD', '')}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")

    def get_json(odata_path):
        if not isinstance(odata_path, str) or not odata_path.startswith("/redfish/v1") or ".." in odata_path.split("/"):
            raise ValueError(f"Unexpected Redfish path: {odata_path!r}")
        req = urllib.request.Request(endpoint + odata_path, headers=headers)
        with urllib.request.urlopen(req, timeout=20, context=context) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Redfish HTTP {resp.status}")
            data = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Redfish response must be a JSON object")
            return data

    def _finite_reading(val):
        return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))

    try:
        chassis_root = get_json("/redfish/v1/Chassis")
        members = [m.get("@odata.id") for m in chassis_root.get("Members", []) if isinstance(m, dict) and m.get("@odata.id")]
        if not members:
            return False, []
        sensors, seen = [], set()
        for member_path in members:
            chassis = get_json(member_path)
            thermal_path = (chassis.get("Thermal") or {}).get("@odata.id")
            if thermal_path:
                thermal = get_json(thermal_path)
                for temp in thermal.get("Temperatures") or []:
                    status = temp.get("Status") or {}
                    if status.get("State") == "Absent":
                        continue
                    reading = temp.get("ReadingCelsius")
                    health = REDFISH_HEALTH.get(str(status.get("Health") or "OK").lower())
                    if not _finite_reading(reading) or health is None:
                        continue
                    name = _unique_name(str(temp.get("Name") or temp.get("MemberId") or "Temp"), seen)
                    sensors.append((f'sensor="{label(name)}",unit="degrees C"', float(reading), health))
                for fan in thermal.get("Fans") or []:
                    status = fan.get("Status") or {}
                    if status.get("State") == "Absent":
                        continue
                    reading = fan.get("Reading")
                    health = REDFISH_HEALTH.get(str(status.get("Health") or "OK").lower())
                    if not _finite_reading(reading) or health is None:
                        continue
                    unit = str(fan.get("ReadingUnits") or "RPM")
                    name = _unique_name(str(fan.get("Name") or fan.get("MemberId") or "Fan"), seen)
                    sensors.append((f'sensor="{label(name)}",unit="{label(unit)}"', float(reading), health))
            power_path = (chassis.get("Power") or {}).get("@odata.id")
            if power_path:
                power = get_json(power_path)
                for volt in power.get("Voltages") or []:
                    status = volt.get("Status") or {}
                    if status.get("State") == "Absent":
                        continue
                    reading = volt.get("ReadingVolts")
                    health = REDFISH_HEALTH.get(str(status.get("Health") or "OK").lower())
                    if not _finite_reading(reading) or health is None:
                        continue
                    name = _unique_name(str(volt.get("Name") or volt.get("MemberId") or "Voltage"), seen)
                    sensors.append((f'sensor="{label(name)}",unit="Volts"', float(reading), health))
                for ctrl in power.get("PowerControl") or []:
                    status = ctrl.get("Status") or {}
                    if status.get("State") == "Absent":
                        continue
                    reading = ctrl.get("PowerConsumedWatts")
                    health = REDFISH_HEALTH.get(str(status.get("Health") or "OK").lower())
                    if not _finite_reading(reading) or health is None:
                        continue
                    name = _unique_name(str(ctrl.get("Name") or ctrl.get("MemberId") or "Power"), seen)
                    sensors.append((f'sensor="{label(name)}",unit="Watts"', float(reading), health))
        return True, sensors
    except (OSError, ValueError, RuntimeError, urllib.error.URLError):
        return False, []


def bmc_sensors(devices, redfish_config=REDFISH_CONFIG):
    """None without a BMC; otherwise whether ipmitool or Redfish answered and its
    threshold sensors as (labels, reading, state). Discrete and unread sensors are skipped."""
    if not any(os.path.exists(device) for device in devices):
        return redfish_sensors(redfish_config)
    try:
        result = subprocess.run(["ipmitool", "sensor"], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return False, []
    sensors, seen = [], set()
    for line in result.stdout.splitlines():
        fields = [field.strip() for field in line.split("|")]
        if len(fields) < 4 or fields[3] not in BMC_STATUS:
            continue
        try:
            reading = float(fields[1])
        except ValueError:
            continue
        name = _unique_name(fields[0], seen)
        sensors.append((f'sensor="{label(name)}",unit="{label(fields[2])}"', reading, BMC_STATUS[fields[3]]))
    return result.returncode == 0 and bool(result.stdout.strip()), sensors


def render(disks, bmc=None):
    lines = []
    for family, description in FAMILIES.items():
        rows = [f"{family}{{{labels}}} {samples[family]}" for labels, samples in disks if family in samples]
        if rows:
            lines += [f"# HELP {family} {description}", f"# TYPE {family} gauge", *rows]
    if bmc is not None:
        answered, sensors = bmc
        lines += ["# HELP swirl_cloud_bmc_read_ok Whether IPMI or Redfish returned the BMC's sensors.",
                  "# TYPE swirl_cloud_bmc_read_ok gauge", f"swirl_cloud_bmc_read_ok {int(answered)}"]
        for family, description, column in BMC_FAMILIES if sensors else ():
            lines += [f"# HELP {family} {description}", f"# TYPE {family} gauge",
                      *(f"{family}{{{sensor[0]}}} {sensor[column]:g}" for sensor in sensors)]
    lines += ["# HELP swirl_cloud_smart_metrics_timestamp_seconds When these metrics were written.",
              "# TYPE swirl_cloud_smart_metrics_timestamp_seconds gauge",
              f"swirl_cloud_smart_metrics_timestamp_seconds {int(time.time())}"]
    return "\n".join(lines) + "\n"


def main(path=METRICS, ipmi_devices=IPMI_DEVICES, sys_block=SYS_BLOCK, redfish_config=REDFISH_CONFIG):
    devices = smartctl("--scan-open").get("devices", [])
    disks = [disk_metrics(device["name"], device.get("type", "auto")) for device in devices
             if device.get("name") and not network_disk(device["name"], sys_block)]
    bmc = bmc_sensors(ipmi_devices, redfish_config)
    directory = os.path.dirname(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".swirl_cloud_smart.", dir=directory)
    try:
        with os.fdopen(descriptor, "w") as handle:
            handle.write(render(disks, bmc))
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


if __name__ == "__main__":
    sys.exit(main())
EOF
  write_root_file /etc/systemd/system/swirl-cloud-smart-metrics.service <<'EOF'
[Unit]
Description=Export Swirl Cloud disk SMART health for node-exporter

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/swirl-cloud-smart-metrics
EOF
  write_root_file /etc/systemd/system/swirl-cloud-smart-metrics.timer <<'EOF'
[Unit]
Description=Refresh the Swirl Cloud disk SMART metrics hourly

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now swirl-cloud-smart-metrics.timer >/dev/null
  sudo systemctl start swirl-cloud-smart-metrics.service
}
