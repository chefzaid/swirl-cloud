"""Public application targets managed by one shared delivery platform."""
import copy
import ipaddress

try:
    from .cloud_validation import canonical_json
except ImportError:
    from cloud_validation import canonical_json
from pathlib import Path
import re
from urllib.parse import urlparse

import yaml

ENVIRONMENTS = {"int": "testing", "uat": "staging", "prod": "production"}
SHARED_NAMESPACE = "apps"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\Z")
CLUSTER_LOCAL_DNS = ".svc.cluster.local"
KAFKA_BROKER = "Kafka broker"
# Tailscale's node addresses (the RFC 6598 shared address space).
TAILSCALE_ADDRESSES = ipaddress.ip_network("100.64.0.0/10")


class InventoryError(ValueError):
    pass


class PublicLoader(yaml.SafeLoader):
    pass


def mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise InventoryError("Inventory keys must be unique strings")
        result[key] = loader.construct_object(value_node)
    return result


PublicLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)


def fields(value, allowed, required, label):
    if not isinstance(value, dict) or set(value) - set(allowed) or set(required) - set(value):
        raise InventoryError(f"Invalid {label} fields; expected public fields: {', '.join(sorted(allowed))}")


def host(value, label):
    if isinstance(value, str):
        try:
            ipaddress.ip_address(value)
            return value
        except ValueError:
            if DOMAIN.fullmatch(value) and len(value) <= 253:
                return value
    raise InventoryError(f"{label} must be an IP address or fully qualified DNS name")


def endpoint(value, label, *, https=False, path=False):
    if not isinstance(value, str):
        raise InventoryError(f"{label} must be a URL")
    parsed = urlparse(value)
    try:
        port = parsed.port
    except ValueError:
        raise InventoryError(f"Invalid port in {label}") from None
    if (parsed.scheme not in (("https",) if https else ("http", "https")) or
            not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or
            (not path and parsed.path not in ("", "/")) or (port is not None and not 1 <= port <= 65535)):
        raise InventoryError(f"{label} must be a {'HTTPS' if https else 'HTTP(S)'} URL without credentials")
    host(parsed.hostname, label)
    return value.rstrip("/")


def port(value, label):
    if type(value) is not int or not 1 <= value <= 65535:
        raise InventoryError(f"{label} must be an integer TCP port")
    return value


def validate_datastores(services, local):
    for name in ("postgres", "redis"):
        fields(services[name], {"host", "port", "tls"}, {"host", "port"}, name)
        host(services[name]["host"], name)
        if local and not services[name]["host"].endswith(CLUSTER_LOCAL_DNS):
            raise InventoryError("Local PostgreSQL and Redis must use cluster-local service DNS")
        port(services[name]["port"], name)
        if "tls" in services[name] and type(services[name]["tls"]) is not bool:
            raise InventoryError(f"{name}.tls must be boolean")
        if services[name].get("tls"):
            raise InventoryError("Managed datastore listeners use authenticated plaintext inside Tailscale; TLS listeners are not configured")


def validate_kafka(services):
    fields(services["kafka"], {"bootstrapServers", "brokers", "securityProtocol"}, {"bootstrapServers"}, "kafka")
    bootstrap = services["kafka"]["bootstrapServers"]
    if not isinstance(bootstrap, str) or not bootstrap:
        raise InventoryError("Kafka requires reachable authenticated bootstrap servers")
    for address in bootstrap.split(","):
        parsed = urlparse("//" + address)
        try:
            if not parsed.hostname or parsed.port is None or parsed.path or parsed.username:
                raise ValueError()
            host(parsed.hostname, KAFKA_BROKER)
            port(parsed.port, KAFKA_BROKER)
        except ValueError:
            raise InventoryError("Kafka bootstrapServers must contain comma-separated host:port endpoints") from None
    protocol = services["kafka"].setdefault("securityProtocol", "SASL_PLAINTEXT")
    if protocol != "SASL_PLAINTEXT":
        raise InventoryError("The managed Kafka listener requires SASL_PLAINTEXT inside the verified Tailscale transport")


def validate_kafka_brokers(services):
    if "brokers" in services["kafka"]:
        brokers = services["kafka"]["brokers"]
        if not isinstance(brokers, list) or not brokers:
            raise InventoryError("Kafka brokers must be a nonempty list")
        identities = set()
        for broker in brokers:
            fields(broker, {"id", "host", "port"}, {"id", "host", "port"}, KAFKA_BROKER)
            if type(broker["id"]) is not int or broker["id"] < 0 or broker["id"] in identities:
                raise InventoryError("Kafka broker IDs must be unique nonnegative integers")
            identities.add(broker["id"])
            host(broker["host"], KAFKA_BROKER)
            port(broker["port"], KAFKA_BROKER)


def validate_vault(services, gateway, local):
    fields(services["vault"], {"url", "caSecretName"}, {"url"}, "vault")
    services["vault"]["url"] = endpoint(services["vault"]["url"], "Vault")
    if urlparse(services["vault"]["url"]).scheme == "http" and urlparse(services["vault"]["url"]).hostname != (gateway or {}).get("address") and not (local and urlparse(services["vault"]["url"]).hostname.endswith(CLUSTER_LOCAL_DNS)):
        raise InventoryError("Plain HTTP Vault must use the encrypted private gateway")
    if services["vault"].get("caSecretName") and not LABEL.fullmatch(services["vault"]["caSecretName"]):
        raise InventoryError("Vault caSecretName must be a Kubernetes name")


def validate_services(services, gateway, *, local):
    fields(services, {"postgres", "redis", "kafka", "vault", "registry", "keycloak"},
           {"postgres", "redis", "kafka", "vault", "registry", "keycloak"}, "shared services")
    validate_datastores(services, local)
    validate_kafka(services)
    validate_kafka_brokers(services)
    validate_vault(services, gateway, local)
    fields(services["registry"], {"host", "mirrorEndpoint"}, {"host", "mirrorEndpoint"}, "registry")
    host(services["registry"]["host"], "Registry hostname")
    services["registry"]["mirrorEndpoint"] = endpoint(services["registry"]["mirrorEndpoint"], "Registry mirror")
    fields(services["keycloak"], {"url", "realm"}, {"url", "realm"}, "keycloak")
    services["keycloak"]["url"] = endpoint(services["keycloak"]["url"], "Keycloak", https=True, path=True)
    if not isinstance(services["keycloak"]["realm"], str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", services["keycloak"]["realm"]) or services["keycloak"]["realm"] == "master":
        raise InventoryError("Use an application Keycloak realm")
    return services


def validate_platform(data, allow_partial):
    """Check the inventory's version, platform and declared targets; whether any target is remote."""
    fields(data, {"version", "platform", "environments"}, {"version", "platform", "environments"}, "inventory")
    if type(data["version"]) is not int or data["version"] != 1:
        raise InventoryError("Unsupported deployment inventory version")
    platform = data["platform"]
    fields(platform, {"domain", "internalDomain", "services", "gateway", "hostnameStyle"}, {"domain", "internalDomain", "services"}, "platform")
    style = platform.setdefault("hostnameStyle", "nested")
    if style not in ("nested", "suffix"):
        raise InventoryError("hostnameStyle must be nested or suffix")
    targets = data["environments"]
    if not isinstance(targets, dict) or not targets or set(targets) - ENVIRONMENTS.keys() or (not allow_partial and set(targets) != ENVIRONMENTS.keys()):
        raise InventoryError("Declare int, uat and prod deployment targets")
    remote = any(not isinstance(target, dict) or target.get("mode", "remote") != "local" for target in targets.values())
    if not all(isinstance(platform[key], str) and DOMAIN.fullmatch(platform[key]) for key in ("domain", "internalDomain")):
        raise InventoryError("Platform domains must be fully qualified DNS names")
    if platform["domain"] == platform["internalDomain"]:
        raise InventoryError("Public and private platform domains must differ")
    return remote


def validate_gateway(gateway):
    """The gateway's Tailscale node networks."""
    fields(gateway, {"address", "nodeCIDRs", "transport", "interface", "nodeName"},
           {"address", "nodeCIDRs", "transport"}, "private service gateway")
    try:
        address = ipaddress.ip_address(gateway["address"])
        if address.version != 4 or address not in TAILSCALE_ADDRESSES:
            raise ValueError()
        if not isinstance(gateway["nodeCIDRs"], list) or not gateway["nodeCIDRs"]:
            raise ValueError()
        networks = [ipaddress.ip_network(cidr, strict=True) for cidr in gateway["nodeCIDRs"]]
        if any(network.version != 4 or not network.subnet_of(TAILSCALE_ADDRESSES) for network in networks) or not any(address in network for network in networks):
            raise ValueError()
    except (ValueError, TypeError):
        raise InventoryError("Gateway address and nodeCIDRs must identify the platform's Tailscale nodes") from None
    if gateway["transport"] != "tailscale" or gateway.setdefault("interface", "tailscale0") != "tailscale0":
        raise InventoryError("Shared plaintext services require the verified Tailscale transport")
    if "nodeName" in gateway and (not isinstance(gateway["nodeName"], str) or not LABEL.fullmatch(gateway["nodeName"])):
        raise InventoryError("Gateway nodeName must identify a registered Kubernetes node")
    return networks


def validate_cluster(environment, target):
    """Check the target's mode and Argo CD destination; whether it is local."""
    mode = target.setdefault("mode", "remote")
    if mode not in ("local", "remote"):
        raise InventoryError("Target mode must be local or remote")
    local = mode == "local"
    if local:
        target.setdefault("clusterName", "in-cluster")
        target.setdefault("server", "https://kubernetes.default.svc")
    if not isinstance(target.get("clusterName"), str) or not LABEL.fullmatch(target["clusterName"]):
        raise InventoryError("Each deployment target needs a valid clusterName")
    target["server"] = endpoint(target.get("server"), environment + " API", https=True)
    if local and (target["clusterName"] != "in-cluster" or target["server"] != "https://kubernetes.default.svc"):
        raise InventoryError("Local targets use the existing in-cluster Argo destination")
    if not local and (target["clusterName"] == "in-cluster" or urlparse(target["server"]).hostname == "kubernetes.default.svc"):
        raise InventoryError("Use mode local to deploy into the shared platform cluster")
    return local


def claim_cluster(target, local, claimed):
    for value, seen in ((target["clusterName"], claimed["names"]), (target["server"], claimed["servers"])):
        if value in seen and not (local and seen[value] == "local"):
            raise InventoryError("Remote targets require distinct cluster names and API endpoints")
        seen[value] = target["mode"]


def validate_namespace(environment, target, local):
    namespace = target.setdefault("namespace", SHARED_NAMESPACE if environment == "prod" or not local else "apps-" + environment)
    if (not isinstance(namespace, str) or not LABEL.fullmatch(namespace) or namespace in {"default", "infra", "corp", "gitlab-runners"}
            or namespace.startswith(("kube-", "gitlab-runners-"))):
        raise InventoryError("Use an application namespace; platform namespaces are reserved")
    if local and namespace == SHARED_NAMESPACE and environment != "prod":
        raise InventoryError("Only local prod runs in the shared apps namespace; int and uat need dedicated namespaces")
    if shared_namespace(target) and "resourceQuota" in target:
        raise InventoryError("The shared apps namespace has no environment quota; remove prod resourceQuota")
    return namespace


def validate_domain(environment, target, platform):
    """The target's hostname settings, domain, TLS secret and SecretStore names."""
    style = platform["hostnameStyle"]
    suffix = "-" + environment if style == "suffix" and environment != "prod" else ""
    if target.setdefault("hostnameSuffix", suffix) != suffix or target.setdefault("hostnameStyle", style) != style:
        raise InventoryError("Target hostname settings must match the platform hostnameStyle")
    domain = platform["domain"] if environment == "prod" or style == "suffix" else environment + "." + platform["domain"]
    if target.setdefault("domain", domain) != domain:
        raise InventoryError(f"{environment} domain must be {domain}; shared service domains remain unchanged")
    target.setdefault("tlsSecretName", domain.replace(".", "-") + "-tls")
    target.setdefault("secretStoreName", "vault-backend-" + environment)
    for key in ("tlsSecretName", "secretStoreName"):
        if not isinstance(target[key], str) or not LABEL.fullmatch(target[key]):
            raise InventoryError("Secret and store names must be Kubernetes DNS labels")


def validate_target_services(target, platform, gateway, *, local, remote):
    if "services" in target:
        validate_services(target["services"], gateway, local=local)
        if not local and target["services"] != platform["services"]:
            raise InventoryError("Remote targets must use the shared gateway service endpoints")
        if local and gateway and target["services"]["kafka"] != platform["services"]["kafka"]:
            raise InventoryError("Mixed targets must use the shared advertised Kafka broker endpoints")
    elif local:
        if remote or (gateway and not platform["services"]["postgres"]["host"].endswith(CLUSTER_LOCAL_DNS)):
            raise InventoryError("Mixed inventories require local target.services with cluster-local endpoints")
        validate_services(platform["services"], gateway, local=True)


def validate_quota(target):
    if "resourceQuota" in target:
        quota = target["resourceQuota"]
        allowed = {"requests.cpu", "limits.cpu", "requests.memory", "limits.memory", "pods", "persistentvolumeclaims", "requests.storage", "services"}
        if not isinstance(quota, dict) or not quota or set(quota) - allowed or any(not isinstance(v, str) or not re.fullmatch(r"[1-9]\d*(?:[.]\d+)?(?:m|Ki|Mi|Gi|Ti)?", v, re.ASCII) for v in quota.values()):
            raise InventoryError("resourceQuota must contain positive Kubernetes resource quantities")


def allocate_node_networks(environment, target, allocated):
    for cidr in target["nodeCIDRs"]:
        network = ipaddress.ip_network(cidr, strict=True)
        if network.version != 4 or not network.subnet_of(TAILSCALE_ADDRESSES):
            raise ValueError()
        if any(owner != environment and network.overlaps(existing) for owner, existing in allocated):
            raise InventoryError("Separate clusters require disjoint Tailscale nodeCIDRs")
        allocated.append((environment, network))


def _validate_remote_networks(environment, target, allocated):
    if target.setdefault("encryptedTransportInterface", "tailscale0") != "tailscale0":
        raise InventoryError("Application nodes must reach shared services over tailscale0")
    if not isinstance(target.get("nodeCIDRs"), list) or not target["nodeCIDRs"]:
        raise ValueError()
    allocate_node_networks(environment, target, allocated)


def validate_networks(environment, target, local, allocated):
    try:
        network = ipaddress.ip_network(target["podCIDR"], strict=True)
        if network.version != 4 or not network.is_private:
            raise ValueError()
        if local:
            if "nodeCIDRs" in target or "encryptedTransportInterface" in target:
                raise InventoryError("Local targets reuse platform networking; omit remote node and interface settings")
            return
        _validate_remote_networks(environment, target, allocated)
    except InventoryError:
        # Already names the field at fault; the generic message below would hide it.
        raise
    except (ValueError, TypeError):
        raise InventoryError(f"{environment} requires a private podCIDR and, for remote targets, limited nodeCIDRs") from None


def validate_target(environment, target, platform, gateway, remote, claimed):
    fields(target, {"mode", "clusterName", "server", "namespace", "domain", "ingressAddress", "podCIDR", "nodeCIDRs", "tlsSecretName", "encryptedTransportInterface", "secretStoreName", "services", "resourceQuota", "hostnameSuffix", "hostnameStyle"},
           {"ingressAddress", "podCIDR"}, environment)
    local = validate_cluster(environment, target)
    claim_cluster(target, local, claimed)
    namespace = validate_namespace(environment, target, local)
    destination = (target["server"], namespace)
    if destination in claimed["destinations"]:
        raise InventoryError("Environments sharing a cluster require distinct namespaces")
    claimed["destinations"].add(destination)
    validate_domain(environment, target, platform)
    store_identity = (target["server"], target["secretStoreName"])
    if store_identity in claimed["stores"]:
        raise InventoryError("Environments sharing a cluster require distinct SecretStores")
    claimed["stores"].add(store_identity)
    if local:
        if claimed["podCIDR"] and target["podCIDR"] != claimed["podCIDR"]:
            raise InventoryError("Local environments must use the same platform podCIDR")
        claimed["podCIDR"] = target["podCIDR"]
    validate_target_services(target, platform, gateway, local=local, remote=remote)
    validate_quota(target)
    host(target["ingressAddress"], environment + " ingress")
    validate_networks(environment, target, local, claimed["allocated"])


def validate_inventory(document, *, allow_partial=False):
    data = copy.deepcopy(document)
    remote = validate_platform(data, allow_partial)
    platform, targets = data["platform"], data["environments"]
    gateway = platform.get("gateway")
    networks = []
    if remote and gateway is None:
        raise InventoryError("Remote targets require a platform Tailscale gateway")
    if gateway is not None:
        networks = validate_gateway(gateway)
    validate_services(platform["services"], gateway, local=gateway is None)
    # What earlier targets already use: cluster names, API servers, namespaces,
    # SecretStores, the local pod network and Tailscale node networks.
    claimed = {"names": {}, "servers": {}, "destinations": set(), "stores": set(), "podCIDR": None,
               "allocated": [("platform", network) for network in networks]}
    for environment, target in targets.items():
        validate_target(environment, target, platform, gateway, remote, claimed)
    return data


def load_inventory(path, *, allow_partial=False):
    path = Path(path)
    if not path.is_file() or path.stat().st_size > 65536:
        raise InventoryError("Choose a public deployment inventory of at most 64 KiB")
    try:
        return validate_inventory(yaml.load(path.read_text(), Loader=PublicLoader), allow_partial=allow_partial)
    except yaml.YAMLError:
        raise InventoryError("Deployment inventory must be plain YAML or JSON data") from None


def shared_namespace(target):
    """Local prod shares the platform-owned apps namespace with single-environment applications."""
    return target.get("mode", "remote") == "local" and target.get("namespace") == SHARED_NAMESPACE


def uses_central_tls(target):
    return target.get("mode", "remote") == "local" and target.get("hostnameStyle", "nested") == "suffix"


def application_hostname(target, label):
    """Resolve one application label using the registered public hostname contract."""
    suffix = target.get("hostnameSuffix", "")
    if label == "@":
        return (suffix[1:] + "." if suffix else "") + target["domain"]
    if not isinstance(label, str) or not LABEL.fullmatch(label) or len(label + suffix) > 63:
        raise InventoryError("Application labels plus their environment suffix must fit one DNS label")
    return label + suffix + "." + target["domain"]


def effective_services(inventory, name):
    return inventory["environments"][name].get("services", inventory["platform"]["services"])


def environment_context(inventory, name):
    if name not in ENVIRONMENTS or name not in inventory["environments"]:
        raise InventoryError("The selected deployment environment is not registered")
    return {**inventory["environments"][name], "environment": name, "tier": ENVIRONMENTS[name],
            "project": "applications-" + name, "vaultMount": "kubernetes-" + name,
            "centralTLS": uses_central_tls(inventory["environments"][name]),
            "sharedNamespace": shared_namespace(inventory["environments"][name]),
            "platformDomain": inventory["platform"]["domain"]}


def inventory_json(inventory):
    return canonical_json(inventory)
