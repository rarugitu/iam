#!/usr/bin/env bash
# Deploy downtime (PRD §9: < 10 s) of the Helm chart, measured on a
# throwaway two-node kind cluster. Run from the repo root:
#
#   test/deploy/downtime.sh
#
# It builds the iam image twice (two digests), installs the chart with the
# first, then runs `helm upgrade` to the other digest twice while polling
# /readyz through the Service every 100 ms, and prints the longest gap
# between two successful polls:
#   same-node: the other node is cordoned, so iam-0 comes back where it ran;
#   moved:     iam-0's node is cordoned, so it comes back on the other one.
#
# The volumes are hostPath PVs on a directory both nodes mount, so iam-0 can
# move without a volume detach/attach. The "moved" number therefore leaves
# out the cloud disk's attach time (often 10-60 s; BLOCKED.md "Deploy
# downtime"). The cluster and registry are deleted on exit (KEEP=1 keeps
# them). Needs docker, kind, kubectl, helm, openssl and curl.
#
# Workarounds this sandbox needs, harmless elsewhere: /dev/kmsg is mapped to
# /dev/null in the nodes, and images come from a local registry addressed by
# its IP on the kind network (kind puts the network in the nodes' NO_PROXY).
set -euo pipefail

cluster=iam-downtime
registry=iam-downtime-registry
node_image=kindest/node@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
registry_image=registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
host=iam.downtime.test
chart=deploy/helm/iam

work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
poller=
cleanup() {
	if [ -n "$poller" ]; then kill "$poller" 2>/dev/null || true; fi
	if [ "${KEEP:-}" = 1 ]; then
		echo "kept: kind cluster $cluster, registry $registry, KUBECONFIG=$KUBECONFIG"
		return
	fi
	kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
	docker rm -f "$registry" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

log() { printf '%s %s\n' "$(date +%T)" "$*" >&2; }

# --- cluster ----------------------------------------------------------------
# Two schedulable nodes (the control plane's taint is removed below), both
# mounting $work/shared at /shared.
mkdir -p "$work/shared"
cat >"$work/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraMounts: &mounts
      - {hostPath: /dev/null, containerPath: /dev/kmsg}
      - {hostPath: $work/shared, containerPath: /shared}
  - role: worker
    extraMounts: *mounts
EOF
log "creating kind cluster $cluster"
kind create cluster --name "$cluster" --image "$node_image" --config "$work/kind.yaml" --wait 120s >&2
kubectl taint nodes --all node-role.kubernetes.io/control-plane- >/dev/null 2>&1 || true
mapfile -t nodes < <(kubectl get nodes -o name | cut -d/ -f2)

# --- registry and images ----------------------------------------------------
docker rm -f "$registry" >/dev/null 2>&1 || true
docker run -d --name "$registry" --network kind -p 127.0.0.1:5001:5000 "$registry_image" >/dev/null
reg_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$registry")
for n in "${nodes[@]}"; do
	docker exec "$n" sh -c "mkdir -p /etc/containerd/certs.d/$reg_ip:5000 &&
		printf '[host.\"http://$reg_ip:5000\"]\n  capabilities = [\"pull\", \"resolve\"]\n' \
		>/etc/containerd/certs.d/$reg_ip:5000/hosts.toml"
done

# Two digests of the same build: the second differs only by a label.
push() { # label value -> digest
	docker build -q --label "iam.downtime=$1" -t "localhost:5001/iam:$1" . >/dev/null
	docker push -q "localhost:5001/iam:$1" >/dev/null
	docker image inspect -f '{{index .RepoDigests 0}}' "localhost:5001/iam:$1" | cut -d@ -f2
}
log "building and pushing two images"
digest_a=$(push a)
digest_b=$(push b)
[ "$digest_a" != "$digest_b" ] || { echo "the two builds have the same digest" >&2; exit 1; }

# --- prerequisites the chart expects ----------------------------------------
# Stub CRDs: the chart's Certificate and IngressRouteTCP are created but
# nothing acts on them. The TLS Secret is made by hand instead.
for crd in cert-manager.io:certificates:Certificate:v1 traefik.io:ingressroutetcps:IngressRouteTCP:v1alpha1; do
	IFS=: read -r group plural kind version <<<"$crd"
	kubectl apply -f - >/dev/null <<EOF
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: $plural.$group}
spec:
  group: $group
  scope: Namespaced
  names: {plural: $plural, kind: $kind}
  versions:
    - name: $version
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
EOF
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
	-keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
kubectl create secret tls iam-tls --cert "$work/tls.crt" --key "$work/tls.key" >/dev/null
head -c 32 /dev/urandom | base64 >"$work/master.key"
kubectl create secret generic iam-master-key --from-file=master-key="$work/master.key" >/dev/null

# Volumes any node can mount: hostPath PVs on the shared directory,
# pre-bound to the StatefulSet's claims.
docker exec "${nodes[0]}" sh -c 'mkdir -p /shared/data /shared/backup && chmod 0777 /shared/data /shared/backup'
kubectl apply -f - >/dev/null <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: shared}
provisioner: kubernetes.io/no-provisioner
volumeBindingMode: WaitForFirstConsumer
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: iam-data}
spec:
  capacity: {storage: 2Gi}
  accessModes: [ReadWriteOnce]
  storageClassName: shared
  claimRef: {namespace: default, name: data-iam-0}
  hostPath: {path: /shared/data, type: Directory}
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: iam-backup}
spec:
  capacity: {storage: 16Gi}
  accessModes: [ReadWriteOnce]
  storageClassName: shared
  claimRef: {namespace: default, name: backup-iam-0}
  hostPath: {path: /shared/backup, type: Directory}
EOF

# --- install ------------------------------------------------------------------
log "installing the chart"
helm install iam "$chart" --wait --timeout 5m \
	--set image.repository="$reg_ip:5000/iam" --set image.digest="$digest_a" \
	--set issuerHost="$host" --set masterKeySecret=iam-master-key \
	--set certIssuerRef.name=none \
	--set storage.storageClass=shared --set backup.storageClass=shared >/dev/null
# The poller runs on this machine and reaches the Service through a NodePort
# (cordoning a node doesn't stop its kube-proxy), so like a client behind
# Traefik it sees only ready endpoints.
kubectl expose service iam --name iam-downtime --type NodePort >/dev/null
node_port=$(kubectl get service iam-downtime -o jsonpath='{.spec.ports[0].nodePort}')
url=https://$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "${nodes[0]}"):$node_port/readyz
until curl --noproxy '*' -ksf --max-time 1 -o /dev/null "$url"; do sleep 0.2; done

# --- measure --------------------------------------------------------------------
# upgrade <name> <digest> <move>: prints "<name> <gap ms> <from node> -> <to node>".
upgrade() {
	local name=$1 digest=$2 move=$3 uid from to n cordoned=() samples=$work/$1.log
	uid=$(kubectl get pod iam-0 -o jsonpath='{.metadata.uid}')
	from=$(kubectl get pod iam-0 -o jsonpath='{.spec.nodeName}')
	for n in "${nodes[@]}"; do
		if { [ "$move" = 1 ] && [ "$n" = "$from" ]; } || { [ "$move" = 0 ] && [ "$n" != "$from" ]; }; then
			kubectl cordon "$n" >/dev/null
			cordoned+=("$n")
		fi
	done
	(
		while :; do
			code=$(curl --noproxy '*' -ks --max-time 1 -o /dev/null -w '%{http_code}' "$url" || true)
			echo "$(date +%s%3N) $code"
			sleep 0.1
		done
	) >"$samples" &
	poller=$!
	sleep 2
	log "$name: helm upgrade to $digest (iam-0 on $from)"
	helm upgrade iam "$chart" --reuse-values --set image.digest="$digest" --wait --timeout 5m >/dev/null
	until [ "$(kubectl get pod iam-0 -o jsonpath='{.metadata.uid}')" != "$uid" ] &&
		[ "$(tail -n1 "$samples" | cut -d' ' -f2)" = 200 ]; do sleep 0.2; done
	sleep 3
	kill "$poller"
	wait "$poller" 2>/dev/null || true
	poller=
	kubectl uncordon "${cordoned[@]}" >/dev/null
	to=$(kubectl get pod iam-0 -o jsonpath='{.spec.nodeName}')
	if [ "$move" = 1 ] && [ "$to" = "$from" ]; then echo "$name: iam-0 did not move" >&2; exit 1; fi
	if [ "$move" = 0 ] && [ "$to" != "$from" ]; then echo "$name: iam-0 moved" >&2; exit 1; fi
	awk -v name="$name" -v from="$from" -v to="$to" '
		$2 == 200 { if (last && $1 - last > gap) gap = $1 - last; last = $1 }
		END { printf "%-9s longest gap %6d ms  (%s -> %s)\n", name, gap, from, to }' "$samples"
}

upgrade same-node "$digest_b" 0
upgrade moved "$digest_a" 1
