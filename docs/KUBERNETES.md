# Kubernetes with KubeVirt

WS-OS is an operating system, so it cannot be a node of a cluster or a container in a
pod. It can be a virtual machine **inside** a cluster: [KubeVirt](https://kubevirt.io)
runs the machine in a pod, and Services, probes and volumes of Kubernetes work with it.

This was tested in December 2026 with KubeVirt 1.10 on k3s 1.36 and on Google
Kubernetes Engine 1.36, with one node each.
[What was not tested](#limits) is at the end.

Applications are released with `wsos deploy`, as on any server, not with a new image.
Kubernetes only keeps the machine running and sends traffic to it.

## What the cluster needs

- x86-64 nodes with `/dev/kvm`: physical servers, or virtual ones with nested
  virtualization.
- KubeVirt, installed as in [its guide](https://kubevirt.io/user-guide/), with `virtctl`
  on your computer.
- A storage class for volumes of the type `ReadWriteOnce`.

On Google Kubernetes Engine:

- Use a Standard cluster. Nested virtualization can be turned on only when a pool of
  nodes is created: `--enable-nested-virtualization`, with a machine type that has it.
  N2 with the node image `UBUNTU_CONTAINERD` was tested.
- The operator of KubeVirt stays `Pending` until a node has the label it looks for:

  ```bash
  kubectl label node NODE node-role.kubernetes.io/control-plane=
  ```

## The image

Make the keys and `install.toml` as in
[Installing on a server](INSTALL.md#keys-and-secrets). Leave `ssh_allow` out of
`install.toml` for now: [the console](#the-console) says why. Build the image and wrap
it into a container image, which KubeVirt calls a *container disk*:

```bash
mkdir -p out/kubevirt
```

```bash
PROFILE=release MANIFEST=install.toml SECRETS=$HOME/.config/wsos/secrets OUT=out/kubevirt/disk.img tools/build.sh
```

```bash
printf 'FROM scratch\nADD --chown=107:107 disk.img /disk/\n' > out/kubevirt/Dockerfile
```

```bash
docker build -t registry.example.com/wsos:1 out/kubevirt
```

```bash
docker push registry.example.com/wsos:1
```

**The image contains the key of the server and your secrets. Push it only to a private
registry**, and let only this cluster read it.

## The machine

`wsos.yaml`: two empty disks, the machine and a Service for the console.

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: web-data}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 10Gi}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: web-releases}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 10Gi}}
---
apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata: {name: web}
spec:
  runStrategy: Always
  template:
    metadata: {labels: {app: web}}
    spec:
      terminationGracePeriodSeconds: 60
      readinessProbe:
        httpGet: {port: 3000, path: /ready}
        periodSeconds: 5
        failureThreshold: 2
      domain:
        cpu: {cores: 2, model: host-passthrough}
        memory: {guest: 3Gi}
        firmware: {bootloader: {efi: {secureBoot: false}}}
        devices:
          rng: {}
          logSerialConsole: true
          disks:
            - {name: boot, bootOrder: 1, disk: {bus: virtio}}
            - {name: data, disk: {bus: virtio}}
            - {name: releases, disk: {bus: virtio}}
          interfaces:
            - {name: default, masquerade: {}, model: virtio}
      networks:
        - {name: default, pod: {}}
      volumes:
        - name: boot
          containerDisk:
            image: registry.example.com/wsos:1
            imagePullSecret: registry-login
        - name: data
          persistentVolumeClaim: {claimName: web-data}
        - name: releases
          persistentVolumeClaim: {claimName: web-releases}
---
apiVersion: v1
kind: Service
metadata: {name: web-ssh}
spec:
  publishNotReadyAddresses: true
  selector: {app: web}
  ports: [{name: ssh, port: 22}]
```

```bash
kubectl apply -f wsos.yaml
```

- `registry-login` is a Secret with the login of your registry. Delete the line if the
  nodes can read the registry without one.
- Keep the order of the disks: data, then releases. WS-OS formats empty ones by itself.
  Add volumes for `/files` and `/db` after them, when you deploy the manifest that asks
  for them: [Data and backups](DATA.md#disks).
- `host-passthrough` gives the machine the instructions of the processor; Bun needs
  AVX2.
- The boot disk is a temporary copy of the image. Everything that must survive is on the
  two volumes: a machine that was deleted and created again has the same data and the
  same release.
- The size of packets (MTU) comes from the network of the cluster by itself.

Until the first deployment the machine is not ready: no program answers `/ready` yet.
The [liveness probe](#probes) comes after it for the same reason.

The log of the boot:

```bash
kubectl logs -l app=web -c guest-console-log --tail=100
```

## The console

`publishNotReadyAddresses` keeps the console open when the machine is not ready. The
Service has no address outside the cluster; reach it through `kubectl`. The loop starts
the tunnel again after a reboot of the machine:

```bash
while true; do kubectl port-forward service/web-ssh 2222:22; sleep 1; done
```

In another terminal, once:

```bash
echo "[127.0.0.1]:2222 $(cut -d' ' -f1,2 ~/.config/wsos/ssh/host_ed25519.pub)" >> ~/.config/wsos/ssh/known_hosts
```

```bash
export WSOS_SSH_PORT=2222
```

```bash
wsos status wsos@127.0.0.1
```

Through this tunnel every login comes from `10.0.2.1`, the address of the pod as the
machine sees it. If you use `ssh_allow`, put `"10.0.2.1/32"` in it.

## The application

```toml
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
health = "/healthz"
outbound = ["dns", "orders.default.svc.cluster.local:80"]
```

```bash
wsos deploy wsos@127.0.0.1 --manifest wsos.toml --app .
```

```bash
wsos confirm wsos@127.0.0.1
```

- `outbound` opens a Service of the cluster by its full name, with `"dns"`, or by its
  address. Everything else is refused, also the API of Kubernetes and the metadata of
  the cloud.
- A deployment reboots the machine, and a few requests fail in these seconds. The next
  ones can use `--live` and lose none: [Deploying](DEPLOY.md).

## Probes

| Probe | Address | What Kubernetes does |
| --- | --- | --- |
| Readiness | A page of your program, here `/ready` | Takes the machine out of Services and load balancers until it answers 200 again |
| Liveness | `/.wsos/alive` | Deletes the machine and creates a new one with the same volumes |

Add the liveness probe after the first deployment, next to `readinessProbe` in
`wsos.yaml`. Before it nothing listens on the port, and Kubernetes would replace the new
machine every few minutes.

```yaml
livenessProbe:
  httpGet: {port: 3000, path: /.wsos/alive}
  initialDelaySeconds: 60
  periodSeconds: 10
  failureThreshold: 6
```

```bash
kubectl apply -f wsos.yaml
```

```bash
virtctl restart web
```

- Do not use `/.wsos/healthz` for liveness: a failed program or an old certificate would
  restart the whole machine again and again.
  [Which address for what](MONITORING.md#health-of-the-machine).
- WS-OS restarts failed programs by itself: [Health](JOBS-AND-HEALTH.md#health-and-readiness).
  The liveness probe is only for a machine that hangs.
- Six failures by ten seconds are longer than a reboot. With fewer, Kubernetes could
  kill the machine in the middle of a deployment.
- With the numbers above, a program that answered 503 was out of traffic after 8 seconds
  and back 6 seconds after it was ready. A machine that hung was out after 5 seconds and
  replaced after about two and a half minutes: a minute of failures, then
  `terminationGracePeriodSeconds`.
- KubeVirt refuses `virtctl pause` for a machine with such a liveness probe.

## Traffic and the address of the visitor

WS-OS counts limits and bans by the address of the visitor, so this address must reach
it. Otherwise all visitors look like one node or one balancer, and a ban of one is a ban
of all.

### A Service of the type LoadBalancer

```yaml
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  selector: {app: web}
  ports: [{name: http, port: 80, targetPort: 3000}]
```

`externalTrafficPolicy: Local` keeps the address. With `Cluster`, the default,
Kubernetes replaces it with the address of a node.

This suits balancers that pass packets on unchanged. For one that opens its own
connections, use the PROXY protocol or `X-Forwarded-For`.

### PROXY protocol

The balancer writes the address of the visitor at the start of each connection. WS-OS
accepts versions 1 and 2, but only from the networks in `trusted_proxies`; add this line
at the top of the manifest, above `[program.app]`, and deploy:

```text
trusted_proxies = ["35.191.0.0/16", "130.211.0.0/22"]
```

These are the addresses of the proxy balancers of Google; take yours from the
documentation of your balancer.

- From any other address a connection with the PROXY header gets 400.
- Do not list the network of the pods or nodes here: every pod in it could name any
  address.
- `X-Forwarded-For` of the visitor is ignored when the balancer sent the PROXY header.
- A banned visitor gets 403. The balancer and its checks go on working.
- Connections without the header are accepted too, so the balancer can check `/ready`
  with ordinary HTTP.

An example for Google Kubernetes Engine, with a global proxy balancer. The Service makes
a group of endpoints that leads straight to the pod:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: web-proxy
  annotations:
    cloud.google.com/neg: '{"exposed_ports": {"80": {"name": "web-neg"}}}'
spec:
  selector: {app: web}
  ports: [{name: http, port: 80, targetPort: 3000}]
```

Then the balancer. `ZONE` is the zone of the cluster, `NODE_TAG` the network tag of its
nodes:

```bash
gcloud compute firewall-rules create web-proxy --network default --allow tcp:3000 --source-ranges 35.191.0.0/16,130.211.0.0/22 --target-tags NODE_TAG
gcloud compute health-checks create http web-proxy --global --port 3000 --request-path /ready
gcloud compute backend-services create web-proxy --global --load-balancing-scheme EXTERNAL --protocol TCP --health-checks web-proxy --global-health-checks
gcloud compute backend-services add-backend web-proxy --global --network-endpoint-group web-neg --network-endpoint-group-zone ZONE --balancing-mode CONNECTION --max-connections-per-endpoint 1000
gcloud compute target-tcp-proxies create web-proxy --backend-service web-proxy --proxy-header PROXY_V1
gcloud compute forwarding-rules create web-proxy --global --load-balancing-scheme EXTERNAL --target-tcp-proxy web-proxy --ports 80
```

The new balancer closes connections for the first minutes, until Google has set it up
everywhere. This is not an error of the machine.

### Ingress

An Ingress controller sends `X-Forwarded-For`, and WS-OS believes it if the address of
the controller is in `trusted_proxies`. The Service of the controller itself needs
`externalTrafficPolicy: Local`.

The address of a pod changes, so usually the whole network of the pods has to be listed.
Then any pod could name a false address: let only the controller reach the machine, with
a `NetworkPolicy`.

## Limits

- One machine, one set of volumes. A `VirtualMachine` cannot be scaled to several
  copies. For more, create several machines, each with its own volumes, and deploy to
  each.
- Moving a running machine to another node (live migration) was not tested.
- Not tested: programs with domains and HTTPS of WS-OS (`[server.*]`) behind the Services
  above, version 2 of the PROXY protocol from a real balancer, other managed clusters.
- A virtual TPM of KubeVirt (`tpm: {persistent: true}`) keeps
  [secrets out of the image](SECRETS.md#tpm). It was tested on k3s only. KubeVirt asked
  for a volume of the type `ReadWriteMany` for it, which not every storage class has.
