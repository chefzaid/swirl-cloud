// Deletes expired checkpoints (scripts/checkpoint.py): every VolumeSnapshot and
// checkpoint record labelled swirl-cloud.io/checkpoint whose expiry annotation
// has passed. Anything without the label is never touched.
import { readFileSync } from "node:fs";

const api = process.env.KUBERNETES_API || "https://kubernetes.default.svc";
const token = readFileSync(process.env.TOKEN_FILE || "/var/run/secrets/kubernetes.io/serviceaccount/token", "utf8").trim();
const label = "swirl-cloud.io/checkpoint";
const expiresKey = "swirl-cloud.io/checkpoint-expires-at";
const now = Date.now();

async function call(method, path) {
  const response = await fetch(api + path, {
    method,
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok && !(method === "DELETE" && response.status === 404)) {
    throw new Error(`${method} ${path}: HTTP ${response.status}`);
  }
  return method === "GET" ? response.json() : null;
}

const selector = `?labelSelector=${encodeURIComponent(label)}`;
const lists = [
  ["/apis/snapshot.storage.k8s.io/v1/volumesnapshots", (m) => `/apis/snapshot.storage.k8s.io/v1/namespaces/${encodeURIComponent(m.namespace)}/volumesnapshots/${encodeURIComponent(m.name)}`],
  ["/api/v1/namespaces/infra/configmaps", (m) => `/api/v1/namespaces/infra/configmaps/${encodeURIComponent(m.name)}`],
];
const expired = (item) => {
  const expires = Date.parse(item.metadata.annotations?.[expiresKey] || "");
  return !(Number.isNaN(expires) || expires > now);
};
// The lists and the deletions are independent of each other, so they run concurrently.
const responses = await Promise.all(lists.map(([path]) => call("GET", path + selector)));
const deletions = lists.flatMap(([, itemPath], index) => (responses[index].items || []).filter(expired).map((item) => [item, itemPath(item.metadata)]));
await Promise.all(deletions.map(([, path]) => call("DELETE", path)));
for (const [item] of deletions) {
  console.log(`Deleted expired ${item.kind || "object"} ${item.metadata.namespace}/${item.metadata.name} (checkpoint ${item.metadata.labels[label]}).`);
}
console.log(`${deletions.length} expired checkpoint object(s) deleted.`);
