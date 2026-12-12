# iam operations runbooks

Install notes and the procedures PRD §8 asks for: restore, node failure and lost master key, plus the root of trust (§5.2). Rehearse the restore before 1.0 (§8).

The commands assume:

- release `iam` in namespace `iam`, installed from `deploy/helm/iam`;
- the master-key Secret is called `iam-master-key`.

With those, the chart creates these objects:

| Object | Name |
|---|---|
| StatefulSet, Service, Certificate, IngressRouteTCP | `iam` |
| Pod | `iam-0` |
| TLS Secret (written by cert-manager) | `iam-tls` |
| Database claim, mounted at `/data`; the DB is `/data/iam.db` | `data-iam-0` |
| Backup claim, mounted at `/backup` by the backup job; the copies are `/backup/iam-<UTC date>.db`, 14 kept | `backup-iam-0` |
| Backup CronJob | `iam-backup` |

A release whose name contains `iam` (e.g. `iam-prod`) uses that name as the base for every object. Any other release name, say `auth`, gets the base name `auth-iam` (pod `auth-iam-0`, claim `data-auth-iam-0`, and so on).

The image is distroless: it has no shell, and the binary is `/iam`. CLI commands run inside the pod with `kubectl exec`. The pod's environment already holds `IAM_ISSUER`, `IAM_DB` and `IAM_MASTER_KEY_FILE`, so the commands need no flags. Each CLI command is audited, and its audit witness JSON goes to your terminal on stderr. The server's log repeats those entries within a few seconds.

## Install

### Before you start

- Kubernetes with Helm 4, cert-manager and Traefik. The chart needs the Traefik CRDs (`traefik.io/v1alpha1`) and the cert-manager CRDs.
- A cert-manager `ClusterIssuer` or `Issuer` that can issue a certificate for the issuer host.
- **A dedicated issuer host**, e.g. `iam.example.com`, with DNS pointing at Traefik. The host is permanent: it is the passkey RP ID, so changing it later makes every passkey useless and every user must re-enroll. Serve nothing else on this host: iam's `__Host-` cookies are sent to every path on it (§8).
- Every browser app that renews silently must share the issuer's registrable domain (e.g. `app.example.com`). Apps on other domains renew with a full-page redirect or a backend-for-frontend (§8).
- Two storage classes, both with `volumeBindingMode: WaitForFirstConsumer`:
  - for the database: block storage, never NFS (SQLite WAL is unsafe on NFS);
  - for backups: encrypted at rest (§8).
- The release image digest (`sha256:…`). The chart takes digests only, not tags. Pushing a `v*` tag runs `.github/workflows/release.yml`, which pushes `ghcr.io/rarugitu/iam` by digest only (no image tag, for linux/amd64 and linux/arm64) and prints the digest in its log and job summary. After the first push, check the package's visibility on GitHub: if it is private, the namespace's `default` service account needs an image pull secret for ghcr.io (the chart sets none).

### Steps

1. Create the namespace and the master key. The key is 32 random bytes, base64-encoded (§6):

   ```bash
   kubectl create namespace iam
   umask 077
   head -c 32 /dev/urandom | base64 > master.key
   kubectl -n iam create secret generic iam-master-key --from-file=master-key=master.key
   ```

   Store `master.key` somewhere safe, **apart from the database backups** (for example a password manager or an offline safe), then delete the local file. Without the master key nobody can verify the audit log, and iam can't open its signing keys.

2. Write `values-iam.yaml`. Every value here is required:

   ```yaml
   image:
     digest: sha256:<release digest>
   issuerHost: iam.example.com
   masterKeySecret: iam-master-key
   certIssuerRef:
     name: <your issuer>
     kind: ClusterIssuer   # or Issuer
   backup:
     storageClass: <encrypted storage class>
   ```

   Optional values: `storage.storageClass` (empty means the cluster default), `storage.size` (2Gi), `backup.size` (16Gi), `backup.schedule` (`0 3 * * *`) and `traefikEntryPoint` (`websecure`). Storage classes and sizes can't change after install, because they come from StatefulSet claim templates. To resize later, edit the PVCs.

3. Install, then wait for the certificate and the pod:

   ```bash
   helm install iam deploy/helm/iam --namespace iam -f values-iam.yaml
   kubectl -n iam wait --for=condition=Ready certificate/iam --timeout=10m
   kubectl -n iam rollout status sts/iam --timeout=10m
   curl -fsS https://iam.example.com/readyz
   ```

   `/readyz` answers `ok` once the database is writable and the active signing key is loaded. On first start iam creates its signing key.

4. Create the first admin, then open the printed link in a browser within 24 h and register a passkey:

   ```bash
   kubectl -n iam exec iam-0 -- /iam admin create <username>
   ```

   The link (`https://<issuer host>/enroll#<token>`) is on stdout. Treat it as a secret until it is used. Enrolling signs you in: **Admin** in the top bar opens the admin pages, and iam's address (`https://<issuer host>/`) always leads to My passkeys while you are signed in. Add a second passkey under "My passkeys": otherwise the CLI below is the only way back in (§6).

5. Restrict the root of trust with namespace RBAC (next section).

### Upgrade

A new version may migrate the schema, and migrations are forward-only: an older binary refuses a newer database ("database schema version N is newer than this binary"). In that case, going back means restoring the pre-upgrade backup. A backup run replaces the copy of its UTC day (see [Backups](#backups)), so a scheduled run later that day, made by the new version, would replace the pre-upgrade copy. So suspend the backup CronJob, take a manual backup, and upgrade:

```bash
kubectl -n iam patch cronjob iam-backup -p '{"spec":{"suspend":true}}'
# then the manual backup from "Backups" below
# set image.digest to the new digest in values-iam.yaml, then:
helm upgrade iam deploy/helm/iam --namespace iam -f values-iam.yaml
kubectl -n iam rollout status sts/iam --timeout=10m
```

The one replica restarts, which causes a few seconds of downtime. The target is under 10 s when `iam-0` restarts on its node (§9): the longest `/readyz` gap measured on a two-node kind cluster (`test/deploy/downtime.sh`, three runs each) was 3.45–3.49 s on the same node and 3.46–3.56 s after a move. That move used a volume both nodes share; on a cloud disk, a move to another node adds the time to detach and attach the volume, often 10–60 s (§8). iam drains in-flight requests on SIGTERM. Sessions and passkeys survive the restart. Sign-ins and authorization requests that are in progress are lost, and users retry them.

Once the new version works, resume backups. `helm upgrade` may already have cleared `suspend`; check the SUSPEND column:

```bash
kubectl -n iam patch cronjob iam-backup -p '{"spec":{"suspend":false}}'
kubectl -n iam get cronjob iam-backup
```

To go back instead, scale to 0 and follow [Restore](#restore) steps 1–4 with the pre-upgrade copy. Then, in place of step 5, start the old version with `helm rollback iam --namespace iam` (or `helm upgrade` with the old digest). Scaling up with the new digest would migrate the restored database again. Then check that `kubectl -n iam get sts iam -o wide` shows the old image with 1 replica; if it still shows 0, scale to 1.

### Service worker

iam's UI registers a service worker, `/sw.js` (NAV §5.10). Its only job is the offline page: it handles `GET` navigations to UI pages, passes every response back unchanged, stores nothing, and never touches the OIDC endpoints or `/api/*`. A failed TLS handshake (an expired certificate, or a proxy intercepting TLS) also makes a page load fail, so the worker shows "Can't reach iam" there instead of the browser's certificate warning: when users report that page while iam is up, check the certificate. Each release's worker takes over at once. Browsers check `/sw.js` for a new version as users navigate, at least once a day.

If the worker ever misbehaves, **removing `/sw.js` from a release isn't enough**: browsers keep running a worker whose script can't be fetched. Instead, release a version whose `/sw.js` unregisters itself and whose UI no longer registers one:

```js
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.registration.unregister()));
```

Each browser drops the worker the next time it checks for an update, usually at the user's next visit.

### Uninstall

`helm uninstall iam -n iam` keeps both claims (`data-iam-0`, `backup-iam-0`) and the master-key Secret. Delete those by hand only after copying the data elsewhere.

## Root of trust

Whoever can run the binary against the data controls iam (§5.2). They can create an admin (`iam admin create`), read every table, and with the master key forge audit entries. On Kubernetes, that power comes from any of these:

- `pods/exec`, `pods/attach` or `pods/ephemeralcontainers` (`kubectl debug`) in namespace `iam`, and cluster-wide `nodes/proxy`, which reaches the kubelet's exec API;
- creating or changing workloads in `iam` (pods, jobs, cronjobs, deployments, the StatefulSet): any pod there can mount `data-iam-0` and `iam-master-key`;
- reading the Secret `iam-master-key` (`get`, `list` or `watch` on secrets);
- changing RBAC in `iam` (roles and rolebindings, the `bind` and `escalate` verbs) or `impersonate`, which grant any of the above;
- the volumes behind `data-iam-0` and `backup-iam-0`, their snapshots, and copies made by the cluster's backup tooling;
- etcd, its snapshots and the control-plane nodes, where the Secret is stored (unencrypted unless the cluster encrypts Secrets at rest);
- root on the node that runs `iam-0`, and cluster-admin;
- off-cluster copies: the backed-up master key, and database copies such as `iam-backup.db` below.

Grant these only to the people who operate iam: bind namespace roles to them, and to nobody else. Keep the master key out of the backups that hold the database: exclude Secret `iam-master-key` from namespace backups, or store those backups under separate access (§8).

To review one user, list everything they may do in the namespace, and look for the verbs above. For a group, add `--as-group=<group>`, for example `--as=probe --as-group=<group>`:

```bash
kubectl -n iam auth can-i --list --as=<user>
```

Every CLI action is audited with actor `cli` (§5.8), and iam's container log repeats the entry. The audit log can't show reads of the database, the volumes or the Secret.

### Admin locked out (sole admin lost every passkey)

```bash
kubectl -n iam exec iam-0 -- /iam admin reenroll <username>
```

The command prints a link. For an active user it is a re-enroll link, valid 1 h: using it deletes the user's old passkeys and sessions and stores the new passkey (§5.2). A user who never enrolled gets a fresh 24 h enrollment link instead. Either way, the user's earlier unused link stops working. A disabled user gets no link. If no admin can sign in at all, create a new one with `iam admin create <new-username>`.

### A user lost a device

Remove the lost device's passkey, which also signs that device out (§5.2):

- The user, signed in on another device, removes it under "My passkeys". Every other browser where they are signed in is signed out; the one they use stays signed in.
- An admin removes it on the user's page in the admin UI (Users, then the user, then Passkeys). Every browser signed in as that user is signed out (only the admin's own browser stays signed in when admins remove their own passkey).

Either way the removal is audited as `passkey.removed`, and the ended sessions, if there were any, as `session.ended` with `reason=passkey_removed`. Apps signed in on the lost device keep their tokens until they next renew (≤ 10 min), when `prompt=none` returns `login_required`.

An active user's last passkey can't be removed, by the user or by an admin (§5.2, §5.7). If it was the only one, issue a re-enroll link ("Issue re-enroll link" on the user's page; `iam admin reenroll` for an admin who can't sign in): using it deletes all of the user's passkeys and sessions. If the device may be in someone else's hands, disable the user first: that ends their sessions at once, and a disabled user's last passkey can be removed. Re-enabling a user without passkeys makes them invited; then issue an enrollment link ("Issue enrollment link").

## Backups

The CronJob `iam-backup` runs `/iam backup /backup` daily (`backup.schedule`). It runs on iam's node, because the database volume is ReadWriteOnce. The copy is made with `VACUUM INTO` while the server runs, and it is a single self-contained SQLite file (no `-wal`). Each run is audited as `backup.started` (the copy contains this entry) and `backup.written`, which also names the old copies the run deleted.

Each run writes `/backup/iam-<UTC date>.db`, for example `/backup/iam-2026-12-04.db`; a second run on the same UTC day replaces that day's copy. The copy is written to a temporary file and renamed into place, so a failed run keeps the earlier copies. Once the new copy is in place, the run deletes the oldest dated copies so that 14 remain, the new one included (§8, §12.1). It deletes only regular files named exactly `iam-YYYY-MM-DD.db`; other files on the backup volume stay. Copies dated after the run's UTC date (left by a node clock that ran ahead) are not counted toward the 14 and never deleted; each run lists them as `kept future-dated backup` lines and in `backup.written` (`future=`). They also take space on the volume, so once the clock is right, check them and delete them by hand. The volume holds 15 copies at a time (14 plus the one being written): the default `backup.size` of 16Gi fits a database of up to about 1 GB (3,000 users and a year of audit entries take about 411 MB). Getting copies off the cluster is the job of the cluster's backup tooling (§8).

Charts before PRD v3.2 wrote one fixed file, `/backup/iam.db`. The dated runs leave it alone; delete it by hand once dated copies exist.

Back up on demand, e.g. before an upgrade. A manual run replaces that day's copy, and may delete the oldest one. It ignores the CronJob's `concurrencyPolicy`, so first make sure no backup job is active (`kubectl -n iam get jobs`, COMPLETIONS `0/1`): two runs would write the same temporary file. If the job fails, `wait` runs until its timeout, and `kubectl logs` shows why:

```bash
kubectl -n iam get jobs
kubectl -n iam create job --from=cronjob/iam-backup iam-backup-manual
kubectl -n iam wait --for=condition=Complete job/iam-backup-manual --timeout=30m
kubectl -n iam logs job/iam-backup-manual      # "backup written to /backup/iam-<date>.db", any "removed old backup" and "kept future-dated backup" lines, and the audit JSON
kubectl -n iam delete job iam-backup-manual
```

Check that backups run: `kubectl -n iam get cronjob iam-backup` (LAST SCHEDULE) and `kubectl -n iam get jobs`. A job that fails with "signing keys can't be decrypted with this master key" made no copy and wrote no audit entry: the master key in Secret `iam-master-key` doesn't open the stored signing keys, see [Lost master key](#lost-master-key).

To copy a backup to your machine, use a helper pod that mounts the backup claim read-only. The StatefulSet attaches both of its claims to `iam-0`'s node, so the helper must run there too (pod affinity). It needs a shell and `tar` for `kubectl cp`, so it uses Alpine, pinned by digest:

```bash
kubectl -n iam apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: iam-backup-copy
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
  affinity:
    podAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        - topologyKey: kubernetes.io/hostname
          labelSelector:
            matchLabels: {app.kubernetes.io/instance: iam, app.kubernetes.io/component: server}
  containers:
    - name: shell
      image: alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
      command: ["sleep", "3600"]
      securityContext: {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
      volumeMounts:
        - {name: backup, mountPath: /backup, readOnly: true}
  volumes:
    - name: backup
      persistentVolumeClaim: {claimName: backup-iam-0, readOnly: true}
EOF
kubectl -n iam wait --for=condition=Ready pod/iam-backup-copy --timeout=5m
umask 077   # kubectl cp doesn't keep the copy's 0600 mode
kubectl -n iam exec iam-backup-copy -- ls -l /backup      # pick a date
kubectl -n iam cp iam-backup-copy:/backup/iam-YYYY-MM-DD.db ./iam-backup.db
kubectl -n iam delete pod iam-backup-copy
```

The file holds every user, passkey public key, session hash and audit entry, and the signing keys sealed with the master key. Keep it on encrypted storage, apart from the master key.

## Restore

Restore when the database is lost or corrupt (iam fails to start, or logs SQLite errors), or to undo damage. Target: back within 15 min (§12.1). The steps follow §8: scale to 0, replace the DB file, delete its `-wal` and `-shm` files, scale back to 1. The old files are moved aside, not deleted, so you can undo the restore.

A backup only opens with the master key that was current when the backup was made. If the master key was replaced since then, use the old key, or follow [Lost master key](#lost-master-key) after the restore.

1. Stop iam, and wait for any running backup job to finish:

   ```bash
   kubectl -n iam scale sts/iam --replicas=0
   kubectl -n iam wait --for=delete pod/iam-0 --timeout=2m
   kubectl -n iam get pods -l app.kubernetes.io/component=backup    # none Running
   ```

2. Start a helper pod that mounts both claims. iam's image has no shell, so the helper uses Alpine and runs as iam's user (65532), which keeps file ownership right:

   ```bash
   kubectl -n iam apply -f - <<'EOF'
   apiVersion: v1
   kind: Pod
   metadata:
     name: iam-restore
   spec:
     restartPolicy: Never
     automountServiceAccountToken: false
     securityContext:
       runAsNonRoot: true
       runAsUser: 65532
       runAsGroup: 65532
       fsGroup: 65532
       fsGroupChangePolicy: OnRootMismatch
       seccompProfile: {type: RuntimeDefault}
     containers:
       - name: shell
         image: alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
         command: ["sleep", "3600"]
         securityContext: {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
         volumeMounts:
           - {name: data, mountPath: /data}
           - {name: backup, mountPath: /backup, readOnly: true}
     volumes:
       - name: data
         persistentVolumeClaim: {claimName: data-iam-0}
       - name: backup
         persistentVolumeClaim: {claimName: backup-iam-0, readOnly: true}
   EOF
   kubectl -n iam wait --for=condition=Ready pod/iam-restore --timeout=5m
   kubectl -n iam exec iam-restore -- ls -l --full-time /data /backup
   ```

   Pick a copy by its date (UTC). When you restore to undo damage, take one made before the damage: a later copy contains it.

3. Put the backup in place as `/data/iam.db.new`. Use an on-cluster copy:

   ```bash
   kubectl -n iam exec iam-restore -- cp /backup/iam-YYYY-MM-DD.db /data/iam.db.new
   ```

   or a copy from elsewhere, for example one from the cluster's backup tooling or from [Backups](#backups):

   ```bash
   kubectl -n iam cp ./iam-backup.db iam-restore:/data/iam.db.new
   ```

   Restore only files written by `iam backup` (`/backup/iam-<date>.db`, or copies of the backup volume). A snapshot of the database volume `data-iam-0` holds a live WAL database: `iam.db` alone misses the transactions still in `iam.db-wal`. To use one, restore the whole volume instead of following these steps.

4. Move the current database and its `-wal` and `-shm` files aside, then swap the backup in. A stale `-wal` file next to a replaced database corrupts it, so none may remain:

   ```bash
   kubectl -n iam exec iam-restore -- sh -euc '
     old=/data/before-restore-$(date -u +%Y%m%dT%H%M%SZ)
     mkdir "$old"
     for f in /data/iam.db /data/iam.db-wal /data/iam.db-shm; do
       if [ -e "$f" ]; then mv "$f" "$old/"; fi
     done
     mv /data/iam.db.new /data/iam.db
     ls -l /data "$old"'
   ```

5. Remove the helper and start iam:

   ```bash
   kubectl -n iam delete pod iam-restore
   kubectl -n iam scale sts/iam --replicas=1
   kubectl -n iam rollout status sts/iam --timeout=10m
   curl -fsS https://iam.example.com/readyz
   ```

   If the pod doesn't become ready, look at `kubectl -n iam logs iam-0`. "signing keys can't be decrypted with this master key" means the backup was made under another master key.

6. Check the result:
   - Sign in at `/admin`.
   - On the Audit log page, chain verification says "Verified". The newest entries are the backup's own `backup.started` and anything iam has written since it started.
   - Once everything works, delete the `before-restore-*` directory, using the helper pod again.

7. Reconcile what the backup doesn't have. Everything after the backup's `backup.started` entry is gone from the database, but iam's log witness in the cluster's log pipeline still holds it: search for `"msg":"audit"` lines with a higher `seq`, written before the restore. After the restore, iam reuses those sequence numbers for new entries, so tell the two apart by time. Then act on what you find:
   - `user.disabled`, `user.deleted`, `role.revoked`, `passkey.removed` and `session.ended` are undone, and the restore brings back the sessions they ended. Repeat these changes in the admin UI, and use "End sessions" for the affected users.
   - A `key.deleted` entry with `reason=emergency` means a compromised signing key is back: run `kubectl -n iam exec iam-0 -- /iam keys rotate --emergency` again.
   - Users created or re-enrolled since the backup need new links, and passkeys added since then are gone: users sign in with another passkey or get a re-enroll link. Clients, redirect URIs and roles changed since the backup must be changed again.
   - Signing keys created after the backup are gone. Tokens they signed fail to verify, and apps get new ones at their next renewal (≤ 10 min).

## Node failure

After a node failure the StatefulSet pod stays down: Kubernetes won't start `iam-0` elsewhere until it knows the old one is gone, because two copies writing one SQLite file would corrupt it (§8). Target: back within 15 min (§12.1).

1. Confirm the symptoms. iam's node is `NotReady`. For about 5 minutes (the default not-ready toleration), `iam-0` can still show `Running` on that node, and only then turns `Terminating`. Act on the node's status, not the pod's, or the 15 minutes run out:

   ```bash
   kubectl -n iam get pod iam-0 -o wide
   kubectl get nodes
   ```

2. **Make sure the node is really down**: powered off, terminated in the cloud console, or unreachable and fenced. Don't continue while the old pod might still be running and writing, for example on a node that only lost its connection to the control plane.

3. Tell Kubernetes the node is gone. The out-of-service taint (Kubernetes 1.28 and later) deletes the node's pods and detaches their volumes at once:

   ```bash
   kubectl taint nodes <node> node.kubernetes.io/out-of-service=nodeshutdown:NoExecute
   ```

   Without the taint, force-delete the pod instead. Its volumes (`data-iam-0`, and `backup-iam-0`, which the StatefulSet attaches to the pod too) may then stay attached to the dead node for several minutes, and `kubectl get volumeattachments` shows them until they are detached:

   ```bash
   kubectl -n iam delete pod iam-0 --force --grace-period=0
   ```

4. Watch iam come back on another node (Ctrl-C once it is `Running` and ready), then check it:

   ```bash
   kubectl -n iam get pod iam-0 -o wide -w
   curl -fsS https://iam.example.com/readyz
   ```

   If `iam-0` stays `Pending` with a volume node affinity conflict, the volume is zonal and no healthy node is left in its zone. Add a node in that zone. If the zone is lost, [restore](#restore) a copy from outside the cluster, because the backup claim sits in the same zone as the database. First get new, empty volumes: scale to 0, delete both claims (`kubectl -n iam delete pvc data-iam-0 backup-iam-0`), and scale to 1. iam starts on an empty database, which has no users. Then restore into it from step 1.

5. Later, once the node is repaired or deleted, remove the taint:

   ```bash
   kubectl taint nodes <node> node.kubernetes.io/out-of-service=nodeshutdown:NoExecute-
   ```

Sessions and passkeys survive: they are in the database. Sign-ins and authorization requests that were in progress are lost (they are held in memory), and users retry them. Apps retry silent renewal before signing users out (§8).

## Lost master key

Use this when the master key is lost, or when it leaked: anyone holding it can open the signing keys and forge audit entries (§5.8, §6). If the key is lost, iam refuses to start: the pod restarts again and again, and its log says "signing keys can't be decrypted with this master key; if the master key was lost or replaced, run `iam keys rotate --emergency`; …". `iam backup`, `iam admin create` and `iam admin reenroll` refuse with the same message and write nothing (§5.5), so the daily backup job fails too until step 3 has run: a failing `iam-backup` job with this message is another sign of a lost key, not a separate problem. If the Secret itself is gone, the pod stays in `ContainerCreating`.

**Only when you lost or replaced the key yourself.** If iam refuses to start with that message although nobody changed Secret `iam-master-key`, someone changed the database: treat it as an incident and [restore](#restore) a backup that opens with the current key; don't follow this procedure. From the database alone, iam can't tell a replaced key from stored signing keys and audit entries that were all changed, so `--emergency` would mark such a changed audit log as re-keyed; only the fingerprint check in step 3 would then show that the key wasn't replaced.

What is lost (§8): the signing keys, so tokens in flight stop verifying, and verification of the audit entries written so far. Users, passkeys, sessions, clients and roles are not encrypted, and they stay. Entries written after the rotation verify as before (§5.8).

1. Stop iam, and suspend the backup CronJob. A server still running with the old key couldn't open keys sealed with the new one, and backup runs with the new key fail until step 3 has run, so suspending the job keeps them from piling up as failed jobs:

   ```bash
   kubectl -n iam scale sts/iam --replicas=0
   kubectl -n iam wait --for=delete pod/iam-0 --timeout=2m
   kubectl -n iam patch cronjob iam-backup -p '{"spec":{"suspend":true}}'
   kubectl -n iam get jobs   # wait until no backup job is active (COMPLETIONS 0/1)
   ```

2. Create a new key and replace the Secret, then back the new key up as in [Install](#install). The commands delete and recreate the Secret rather than `kubectl apply` it, because `apply` would keep a copy of the key in the `last-applied-configuration` annotation:

   ```bash
   umask 077
   head -c 32 /dev/urandom | base64 > master.key
   kubectl -n iam delete secret iam-master-key --ignore-not-found
   kubectl -n iam create secret generic iam-master-key --from-file=master-key=master.key
   ```

3. Run `iam keys rotate --emergency` once, in a pod with iam's image, the database and the new key. It is the only iam command that runs while the stored signing keys don't open with the master key. The command deletes every signing key and creates one that signs at once. When the stored signing keys don't open with the new key and no audit entry verifies under it, it first appends an `audit.rekeyed` entry naming the last entry written under the old key, and verification starts there:

   ```bash
   IMAGE=$(kubectl -n iam get sts iam -o jsonpath='{.spec.template.spec.containers[0].image}')
   kubectl -n iam apply -f - <<EOF
   apiVersion: v1
   kind: Pod
   metadata:
     name: iam-rekey
   spec:
     restartPolicy: Never
     automountServiceAccountToken: false
     enableServiceLinks: false
     securityContext:
       runAsNonRoot: true
       runAsUser: 65532
       runAsGroup: 65532
       fsGroup: 65532
       fsGroupChangePolicy: OnRootMismatch
       seccompProfile: {type: RuntimeDefault}
     containers:
       - name: iam
         image: ${IMAGE}
         command: ["/iam", "keys", "rotate", "--emergency"]
         env:
           - {name: IAM_DB, value: /data/iam.db}
           - {name: IAM_MASTER_KEY_FILE, value: /etc/iam/master-key/master-key}
         securityContext: {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
         volumeMounts:
           - {name: data, mountPath: /data}
           - {name: master-key, mountPath: /etc/iam/master-key, readOnly: true}
     volumes:
       - name: data
         persistentVolumeClaim: {claimName: data-iam-0}
       - name: master-key
         secret:
           secretName: iam-master-key
           defaultMode: 0440
           items: [{key: master-key, path: master-key}]
   EOF
   kubectl -n iam wait --for=jsonpath='{.status.phase}'=Succeeded pod/iam-rekey --timeout=5m
   kubectl -n iam logs iam-rekey
   kubectl -n iam delete pod iam-rekey
   ```

   The log shows "removed N signing keys…", "audit log: no entry verifies under this master key; appended audit.rekeyed: entries up to N were written under a replaced master key…", "audit log: this master key's fingerprint is <fingerprint>…" and "signing key <kid> published, signs from <time>", plus the audit JSON (`audit.rekeyed` with `last_seq=N last_hash=<hex>`, `key.deleted` for each old key, then `key.created` with `reason=emergency removed=N`). If the pod ends `Failed`, read its log before you retry.

   Then find entry N in the cluster log pipeline's witness copy: the `"msg":"audit"` line with `"seq":N` from before the key was lost. Every witness line carries `master_key_fingerprint`, a fingerprint of the master key of the iam process that wrote the line (for entries a CLI command wrote while the server ran, the server's line shows the server's key). Each start of iam logs the chain head again, but a start that iam refuses because the master key can't open the signing keys logs nothing, so the restarts under the new key add no line for entry N. The fingerprint is derived from the key with HKDF and reveals nothing about it. Check, in this order:
   - **Fingerprint.** If entry N's `master_key_fingerprint` equals the one `--emergency` printed, the master key was not replaced: the stored signing keys and audit hashes were changed outside iam, and this rotation has labelled that change as a key replacement. Treat it as an incident and [restore](#restore) a backup made before the change; keep the witness copy as the record. A different fingerprint shows that entry N was written under another master key. (Witness lines written by an iam version without this field have none; then this check isn't available.)
   - **Hash.** Entry N's witness `hash` must equal `last_hash` in the `audit.rekeyed` entry, and the witness must hold no entry after N. If the hashes differ, or the witness holds entries after N, entries were removed or replaced before this rotation: keep the witness copy as the record and treat it as an incident.

   Passing both checks shows that the key was really replaced and that nothing was removed from the end of the log. It doesn't show that entries 1 to N are unchanged: someone who can write the database but lacks the master key can change the contents of every entry and keep their stored hashes. So trust one of those entries only after comparing it with its witness line (same `seq`, `time`, `actor`, `action`, `target`, `client_ip` and `details`). When an entry matters, for example in an investigation, read it from the witness copy, not from the database or the Audit log page.

   If no `audit.rekeyed` entry was appended, the log says why, and then "audit log: verification fails at entry M (<reason>); the Audit log page keeps reporting it and pruning stays skipped". The Audit log page keeps reporting the failure at entry M, and the daily pruning stays skipped, until the log verifies again. Keep the cluster log pipeline's witness copy as the record. The cases:
   - "the newest entry verifies under this master key, so no audit.rekeyed entry appended, but an older one doesn't": entries were written with the new key before this step, so the newest entries verify, or the log was changed outside iam. iam commands refuse to write while the stored signing keys don't open (§5.5), so they write under a new key only when no signing key was stored yet: the key was replaced before iam first started (after `iam admin create`, say). iam can't tell where the old key's entries end, so it appends nothing. In that case the only way back to a verifying log is to [restore](#restore) a backup made before the key was replaced and run step 3 on it first, which loses every change since that backup. Otherwise, treat it as an incident.
   - "the newest entry doesn't verify under this master key but entry N does": entry N verifies under the new key but a newer one doesn't, so the log was changed outside iam after entry N: treat it as an incident.
   - "no entry verifies under this master key, but the signing keys open with it": the master key wasn't replaced and every audit entry was changed: treat it as an incident.

4. Start iam and resume the backups:

   ```bash
   kubectl -n iam scale sts/iam --replicas=1
   kubectl -n iam rollout status sts/iam --timeout=10m
   curl -fsS https://iam.example.com/readyz
   kubectl -n iam patch cronjob iam-backup -p '{"spec":{"suspend":false}}'
   ```

Afterwards:

- Apps fetch the new key from `/jwks.json` when they meet its `kid`. Tokens signed by the old keys fail, and apps get new ones through silent renewal, because the iam session still exists.
- **Entries written under the old key can no longer be verified.** The Audit log page says "Entries up to N were written under a replaced master key and can't be verified" and verifies the chain from the `audit.rekeyed` entry onward. For the older entries, the cluster log pipeline's witness copy is the record: compare an entry with its witness line before you trust it (step 3). The daily pruning keeps running and deletes them after the one-year retention period like any other entries.
- Backups made before the rotation hold signing keys sealed with the old key. Restoring one needs the old key, or this procedure again.
