# Pinned kind NetworkPolicy packet probe

Executed 2026-12-01 on macOS arm64. This is independent enforcement evidence
for the bounded direct Pod-IP example, not a general CNI or live-cluster
compatibility claim. Source-derived expectations were recorded in
`docs/plans/2026-12-networkpolicy-feasibility.md` before this cluster ran.

## Pins and exact input bytes

- kind v0.30.0 darwin/arm64 (`kind version`: `kind v0.30.0 go1.24.6 darwin/arm64`), SHA-256 `ceaf40df1d1551c481fb50e3deb5c3deecad5fd599df5469626b70ddf52a1518`.
- `kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a`. `kubectl version -o json` reported server `v1.34.0`, commit `f28b4c9efbca5c5c0af716d9f2d5702667ee8a45`, Linux arm64. Client `v1.33.1`, SHA-256 of `/opt/homebrew/bin/kubectl` `80067beb93d0d71792f6082b269feba44dc0bb8978ab2c97a5bd04fa6cb8b1e1`.
- Pod image `docker.io/library/busybox:1.36.1@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` (multi-platform index; linux/arm64 manifest `sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05`). The image serves HTTP on destination ports 5432 and 443 and supplies `wget` clients.
- Fixture file SHA-256 values:

| File | SHA-256 |
| --- | --- |
| `fixture/kind-config.yaml` | `72f2389159e3e2b95d92a05338e45e3d24f4dff010e816ea50707366646e936b` |
| `fixture/workload.yaml` | `c200b92873af3d7c50445cb5c5a6182b21080b8f394264691696038f143f508b` |
| `fixture/default-deny.yaml` | `b2e78763784d66233297e0630f73a2961c6fad7f3c38939576ae1516f43fd139` |
| `fixture/allow.yaml` | `ec1cf297aa196703d15b76efcf5ebd78d621e5ed7b2bec93cb1a736a060ed685` |
| `fixture/ingress-widen.yaml` | `980bef1121dd97b0f19fc33c111fbdcd09b0caa9fcc5fec47c2536f845607af9` |
| `fixture/egress-remove.yaml` | `cad6c5bf1906c0b4a2f4b4180c4cb140207067872001c9312dc6fc047407dd69` |

The full captured kindnet log is `kindnet.log`, SHA-256
`f01b4f9571e653059f3519ad0eea0e4d1cb1aa73c616b43a31aa093928abc913`.
All three kindnet Pods were `1/1 Running`, zero restarts. Their logs each show
`kube-network-policies` controller start and informer cache sync; no error or
fail line appeared. The explicit default-deny packet control below confirms
that enforcement was active despite kindnet's documented fail-open startup
setting.

## Commands and observed outputs

The local kubeconfig path was
`/private/tmp/soundcheck-networkpolicy-kind/kubeconfig`; its bytes are not
retained. `kubectl --kubeconfig $K` below means that exact path. The commands
were run against the cluster created by:

```sh
kind create cluster --name soundcheck-netpol \
  --image kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a \
  --config fixture/kind-config.yaml --kubeconfig "$K" --wait 180s
kubectl --kubeconfig "$K" apply -f fixture/workload.yaml
kubectl --kubeconfig "$K" wait --for=condition=Ready pods --all -n app --timeout=180s
```

`kind` reported Ready, and `kubectl get nodes -o wide` showed three Ready
v1.34.0 nodes. The direct Pod IPs from `kubectl get pods -A -o wide` were:
`app/frontend=10.244.1.2` on worker, `app/batch=10.244.1.3` on worker,
`app/db=10.244.2.2` on worker2, and `other/frontend=10.244.2.3` on worker2.
The namespace, Pod and node bytes are in `fixture/workload.yaml`.

Each probe used this exact command shape (with the table's namespace, Pod and
port) and a fresh `wget` TCP connection:

```sh
kubectl --kubeconfig "$K" exec -n NAMESPACE POD -- \
  wget -T 3 -qO- http://10.244.2.2:PORT/
```

A success returned exit 0 and `ok`. A block returned exit 1 with
`wget: download timed out` and `command terminated with exit code 1`.

| Applied policy state | Probe source → `app/db` | TCP port | Expected | Observed |
| --- | --- | ---: | --- | --- |
| none | `app/frontend` | 5432 | success control | exit 0, `ok` |
| none | `app/batch` | 5432 | success control | exit 0, `ok` |
| none | `other/frontend` | 5432 | success control | exit 0, `ok` |
| none | `app/frontend` | 443 | success control | exit 0, `ok` |
| `kubectl apply -f fixture/default-deny.yaml` | `app/frontend` | 5432 | blocked enforcement control | exit 1, timeout |
| `default-deny.yaml` | `app/batch` | 5432 | blocked enforcement control | exit 1, timeout |
| `kubectl apply -f fixture/allow.yaml` | `app/frontend` | 5432 | required success | exit 0, `ok` |
| `allow.yaml` | `app/batch` | 5432 | forbidden | exit 1, timeout |
| `allow.yaml` | `other/frontend` | 5432 | forbidden | exit 1, timeout |
| `allow.yaml` | `app/frontend` | 443 | forbidden | exit 1, timeout |
| `kubectl apply -f fixture/ingress-widen.yaml` atop `allow.yaml` | `app/batch` | 5432 | forbidden-flow exposure | exit 0, `ok` |
| `ingress-widen.yaml` atop `allow.yaml` | `other/frontend` | 5432 | cross-namespace control remains blocked | exit 1, timeout |
| restore `allow.yaml`, then apply `fixture/egress-remove.yaml` | `app/frontend` | 5432 | required-flow loss | exit 1, timeout |

Policy updates were observed after the controller had accepted them; this
probe does not establish a convergence-time bound. `wget` success establishes
listener reachability for these fixtures, while the Soundcheck model's Allow
means only NetworkPolicy permission for a new direct Pod-IP connection.

After evidence capture, `kind delete cluster --name soundcheck-netpol` reported
all three nodes removed. `docker ps --format '{{.Names}}' --filter
name=soundcheck-netpol` returned no containers.
