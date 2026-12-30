#!/usr/bin/env bash
# Encrypted volume backups for configure-k3s-backups.sh (ADR 0040). Longhorn
# encrypts a backup only when its volume is encrypted, so Longhorn backs up to
# an S3 endpoint in longhorn-system, an rclone crypt gateway, which encrypts
# every object (XSalsa20-Poly1305, names included) before it reaches the
# off-node storage. Its key comes from the backup repository password, the one
# that already opens the restic archives and sits in the recovery kit; rclone's
# second password is the fixed VOLUME_BACKUP_SALT. Callers set BACKUP_STORAGE
# with its settings and BACKUP_REPOSITORY_PASSWORD.

VOLUME_BACKUP_GATEWAY_IMAGE="$(sed -n 's/^image: //p' "$(dirname "${BASH_SOURCE[0]}")/../../config/volume-backup-gateway.yaml")"
VOLUME_BACKUP_GATEWAY=volume-backup-gateway
VOLUME_BACKUP_SALT=swirl-cloud-volume-backups
# Longhorn's target: the gateway's bucket `volumes`, inside the encrypted
# folder volume-backups/ of the storage (next to restic/ on an NFS export).
# shellcheck disable=SC2034 # Read by configure-k3s-backups.sh.
VOLUME_BACKUP_TARGET="s3://volumes@us-east-1/"
VOLUME_BACKUP_CREDENTIAL=swirl-cloud-volume-backup
VOLUME_BACKUP_STORAGE_VOLUME=swirl-cloud-volume-backup-storage

# The gateway's own S3 keys, kept across reruns so Longhorn's credential stays valid.
volume_backup_gateway_keys() {
  local field value
  for field in S3_ACCESS_KEY S3_SECRET_KEY; do
    value="$(kubectl get secret "$VOLUME_BACKUP_GATEWAY" -n longhorn-system -o "jsonpath={.data.$field}" 2>/dev/null | base64 -d 2>/dev/null || true)"
    if [[ ! "$value" =~ ^[0-9a-f]{24,64}$ ]]; then
      if [[ "$field" == S3_ACCESS_KEY ]]; then value="$(openssl rand -hex 12)"; else value="$(openssl rand -hex 32)"; fi
    fi
    printf -v "VOLUME_BACKUP_$field" '%s' "$value"
  done
  export VOLUME_BACKUP_S3_ACCESS_KEY VOLUME_BACKUP_S3_SECRET_KEY
}

# NFS: a PersistentVolume with Longhorn's soft version 3 options, so an
# unreachable export fails a backup instead of hanging the gateway. Its source
# cannot change in place: a new export replaces the volume and its claim.
apply_volume_backup_storage() {
  local server="${BACKUP_NFS_EXPORT%%:*}" path="${BACKUP_NFS_EXPORT#*:}" current
  current="$(kubectl get persistentvolume "$VOLUME_BACKUP_STORAGE_VOLUME" -o jsonpath='{.spec.nfs.server}:{.spec.nfs.path}' 2>/dev/null || true)"
  if [[ -n "$current" && "$current" != "$server:$path" ]]; then
    kubectl delete deployment "$VOLUME_BACKUP_GATEWAY" -n longhorn-system --ignore-not-found --wait=true >/dev/null
    kubectl delete persistentvolumeclaim "$VOLUME_BACKUP_STORAGE_VOLUME" -n longhorn-system --ignore-not-found --wait=true >/dev/null
    kubectl delete persistentvolume "$VOLUME_BACKUP_STORAGE_VOLUME" --ignore-not-found --wait=true >/dev/null
  fi
  jq -n --arg name "$VOLUME_BACKUP_STORAGE_VOLUME" --arg server "$server" --arg path "$path" '
    {apiVersion:"v1",kind:"List",items:[
      {apiVersion:"v1",kind:"PersistentVolume",metadata:{name:$name,labels:{app:"volume-backup-gateway"}},
       spec:{capacity:{storage:"1Ti"},accessModes:["ReadWriteMany"],persistentVolumeReclaimPolicy:"Retain",
             storageClassName:"",mountOptions:["vers=3","nolock","soft","timeo=600","retrans=5"],
             nfs:{server:$server,path:$path},claimRef:{namespace:"longhorn-system",name:$name}}},
      {apiVersion:"v1",kind:"PersistentVolumeClaim",metadata:{name:$name,namespace:"longhorn-system"},
       spec:{accessModes:["ReadWriteMany"],storageClassName:"",volumeName:$name,resources:{requests:{storage:"1Ti"}}}}]}' \
    | kubectl apply -f - >/dev/null
}

_apply_volume_backup_secrets() {
  local out_var="$1" applied
  # Secrets reach jq through its environment, never its arguments.
  export BACKUP_REPOSITORY_PASSWORD BACKUP_S3_ACCESS_KEY BACKUP_S3_SECRET_KEY
  applied="$(jq -n --arg name "$VOLUME_BACKUP_GATEWAY" --arg storage "$BACKUP_STORAGE" '
    {apiVersion:"v1",kind:"Secret",type:"Opaque",metadata:{name:$name,namespace:"longhorn-system"},
     stringData:({S3_ACCESS_KEY:$ENV.VOLUME_BACKUP_S3_ACCESS_KEY,S3_SECRET_KEY:$ENV.VOLUME_BACKUP_S3_SECRET_KEY,
                  CRYPT_PASSWORD:$ENV.BACKUP_REPOSITORY_PASSWORD}
       + (if $storage == "s3" then {RCLONE_CONFIG_STORAGE_ACCESS_KEY_ID:$ENV.BACKUP_S3_ACCESS_KEY,
                                    RCLONE_CONFIG_STORAGE_SECRET_ACCESS_KEY:$ENV.BACKUP_S3_SECRET_KEY} else {} end))}' \
    | kubectl apply -f -)"
  jq -n --arg name "$VOLUME_BACKUP_CREDENTIAL" --arg endpoint "http://$VOLUME_BACKUP_GATEWAY.longhorn-system.svc.cluster.local:8080" '
    {apiVersion:"v1",kind:"Secret",type:"Opaque",metadata:{name:$name,namespace:"longhorn-system"},
     stringData:{AWS_ACCESS_KEY_ID:$ENV.VOLUME_BACKUP_S3_ACCESS_KEY,AWS_SECRET_ACCESS_KEY:$ENV.VOLUME_BACKUP_S3_SECRET_KEY,
                 AWS_ENDPOINTS:$endpoint,VIRTUAL_HOSTED_STYLE:"false"}}' \
    | kubectl apply -f - >/dev/null
  printf -v "$out_var" '%s' "$applied"
}

apply_volume_backup_gateway() {
  local changed="" remote
  volume_backup_gateway_keys
  _apply_volume_backup_secrets changed
  if [[ "$BACKUP_STORAGE" == nfs ]]; then
    apply_volume_backup_storage
    remote="/backup/$BACKUP_NFS_PATH/volume-backups"
  else
    remote="storage:$BACKUP_S3_BUCKET/volume-backups"
  fi
  # The script holds no secret: passwords are obscured from standard input and
  # the S3 keys stay inside the container.
  # shellcheck disable=SC2016 # Expanded by the container's shell.
  local script='set -eu
RCLONE_CONFIG_SECURE_PASSWORD="$(printf %s "$CRYPT_PASSWORD" | rclone obscure -)"
RCLONE_CONFIG_SECURE_PASSWORD2="$(printf %s "$CRYPT_SALT" | rclone obscure -)"
export RCLONE_CONFIG_SECURE_PASSWORD RCLONE_CONFIG_SECURE_PASSWORD2
unset CRYPT_PASSWORD
rclone mkdir secure:volumes
exec rclone serve s3 secure: --addr :8080 --auth-key "$S3_ACCESS_KEY,$S3_SECRET_KEY" --cache-dir /tmp/rclone --multipart-streaming-buffer-total 256M'
  jq -n --arg name "$VOLUME_BACKUP_GATEWAY" --arg image "$VOLUME_BACKUP_GATEWAY_IMAGE" --arg script "$script" \
        --arg remote "$remote" --arg salt "$VOLUME_BACKUP_SALT" --arg storage "$BACKUP_STORAGE" \
        --arg endpoint "${BACKUP_S3_ENDPOINT:-}" --arg region "${BACKUP_S3_REGION:-}" --arg claim "$VOLUME_BACKUP_STORAGE_VOLUME" '
    ({app:$name}) as $labels |
    ([{name:"RCLONE_CONFIG",value:"/tmp/rclone.conf"},{name:"XDG_CACHE_HOME",value:"/tmp"},
      {name:"CRYPT_SALT",value:$salt},{name:"RCLONE_CONFIG_SECURE_TYPE",value:"crypt"},
      {name:"RCLONE_CONFIG_SECURE_REMOTE",value:$remote}]
     + (if $storage == "s3" then [{name:"RCLONE_CONFIG_STORAGE_TYPE",value:"s3"},
          {name:"RCLONE_CONFIG_STORAGE_PROVIDER",value:"Other"},{name:"RCLONE_CONFIG_STORAGE_ENDPOINT",value:$endpoint},
          {name:"RCLONE_CONFIG_STORAGE_REGION",value:$region},
          # S3 has no folders: markers keep the empty bucket the gateway serves.
          {name:"RCLONE_CONFIG_STORAGE_DIRECTORY_MARKERS",value:"true"}] else [] end)) as $env |
    {apiVersion:"v1",kind:"List",items:[
      {apiVersion:"apps/v1",kind:"Deployment",metadata:{name:$name,namespace:"longhorn-system",labels:$labels},
       spec:{replicas:1,strategy:{type:"Recreate"},selector:{matchLabels:$labels},
         template:{metadata:{labels:$labels},
           spec:{automountServiceAccountToken:false,enableServiceLinks:false,priorityClassName:"platform-standard",
             # UID 100: the user an NFS export such as OVHcloud Backup Storage maps every write to.
             securityContext:{runAsNonRoot:true,runAsUser:100,runAsGroup:100,seccompProfile:{type:"RuntimeDefault"}},
             containers:[{name:"rclone",image:$image,command:["sh","-c",$script],
               envFrom:[{secretRef:{name:$name}}],env:$env,ports:[{name:"s3",containerPort:8080}],
               readinessProbe:{tcpSocket:{port:"s3"},periodSeconds:10},
               livenessProbe:{tcpSocket:{port:"s3"},initialDelaySeconds:30,periodSeconds:30,failureThreshold:6},
               resources:{requests:{cpu:"50m",memory:"128Mi"},limits:{cpu:"2",memory:"768Mi"}},
               securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}},
               volumeMounts:([{name:"tmp",mountPath:"/tmp"}] + (if $storage == "nfs" then [{name:"storage",mountPath:"/backup"}] else [] end))}],
             volumes:([{name:"tmp",emptyDir:{sizeLimit:"2Gi"}}]
               + (if $storage == "nfs" then [{name:"storage",persistentVolumeClaim:{claimName:$claim}}] else [] end))}}}},
      {apiVersion:"v1",kind:"Service",metadata:{name:$name,namespace:"longhorn-system",labels:$labels},
       spec:{selector:$labels,ports:[{name:"s3",port:8080,targetPort:"s3"}]}},
      {apiVersion:"networking.k8s.io/v1",kind:"NetworkPolicy",metadata:{name:$name,namespace:"longhorn-system"},
       spec:{podSelector:{matchLabels:$labels},policyTypes:["Ingress"],
             ingress:[{from:[{podSelector:{}}],ports:[{protocol:"TCP",port:8080}]}]}}]}' \
    | kubectl apply -f - >/dev/null
  # A changed password or storage key reaches the running gateway only on restart.
  [[ "$changed" != *configured* ]] || kubectl rollout restart deployment "$VOLUME_BACKUP_GATEWAY" -n longhorn-system >/dev/null
  if ! kubectl rollout status deployment "$VOLUME_BACKUP_GATEWAY" -n longhorn-system --timeout=180s >/dev/null; then
    echo "The volume backup gateway did not start; see kubectl logs -n longhorn-system deployment/$VOLUME_BACKUP_GATEWAY." >&2
    return 1
  fi
}
