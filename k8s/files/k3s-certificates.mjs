// End dates of this server's K3s certificates, as node-exporter textfile
// metrics (k8s/platform/k3s-certificates.yaml). K3s issues them for a year and
// renews them only when it starts within 120 days of their end, so a server
// whose K3s runs for a year without a restart loses its API certificates.
// Reads the leaf (first) certificate of each .crt file; never reads a key.
import { X509Certificate } from "node:crypto";
import { chmodSync, readdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = process.env.K3S_DATA_DIR || "/k3s";
const textfile = process.env.TEXTFILE_DIR || "/textfile";
const output = `${textfile}/swirl_cloud_k3s_certificates.prom`;
const label = (value) => String(value).replace(/[\\"\n]/g, "_");

export function collect(base = root, now = Date.now()) {
  const rows = [];
  let errors = 0;
  for (const [directory, scope] of [[`${base}/server/tls`, "server"], [`${base}/server/tls/etcd`, "etcd"], [`${base}/agent`, "agent"]]) {
    let names;
    try {
      names = readdirSync(directory).filter((name) => name.endsWith(".crt")).sort();
    } catch (error) {
      if (error.code !== "ENOENT") errors += 1;  // An agent has no server/tls.
      continue;
    }
    for (const name of names) {
      try {
        const certificate = new X509Certificate(readFileSync(`${directory}/${name}`));
        const ends = Math.floor(Date.parse(certificate.validTo) / 1000);
        if (!Number.isFinite(ends)) throw new Error("no end date");
        rows.push(`swirl_cloud_k3s_certificate_expiry_timestamp_seconds{scope="${scope}",file="${label(name)}",ca="${certificate.ca}"} ${ends}`);
      } catch {
        errors += 1;
      }
    }
  }
  return [
    "# HELP swirl_cloud_k3s_certificate_expiry_timestamp_seconds When a K3s certificate of this server ends (its leaf certificate).",
    "# TYPE swirl_cloud_k3s_certificate_expiry_timestamp_seconds gauge",
    ...rows,
    "# HELP swirl_cloud_k3s_certificate_read_errors K3s certificate files that could not be read at the last check.",
    "# TYPE swirl_cloud_k3s_certificate_read_errors gauge",
    `swirl_cloud_k3s_certificate_read_errors ${errors}`,
    "# HELP swirl_cloud_k3s_certificate_check_timestamp_seconds When the K3s certificates were last checked.",
    "# TYPE swirl_cloud_k3s_certificate_check_timestamp_seconds gauge",
    `swirl_cloud_k3s_certificate_check_timestamp_seconds ${Math.floor(now / 1000)}`,
    "",
  ].join("\n");
}

function write() {
  const temporary = `${textfile}/.swirl_cloud_k3s_certificates.${process.pid}`;
  try {
    writeFileSync(temporary, collect());
    chmodSync(temporary, 0o644);
    renameSync(temporary, output);
  } catch (error) {
    try { unlinkSync(temporary); } catch {}
    throw error;
  }
}

// Run as the pod's command. The ConfigMap mounts the script through a symlink and
// Node names the module by its real path, so compare real paths.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  write();
  if (process.env.CHECK_ONCE !== "true") setInterval(write, Number(process.env.CHECK_INTERVAL_SECONDS || 3600) * 1000);
}
