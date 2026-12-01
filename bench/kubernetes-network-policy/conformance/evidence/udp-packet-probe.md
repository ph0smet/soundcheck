# Pinned UDP kind NetworkPolicy packet probe

Executed 2026-12-01 after the TCP probe, using kind v0.30.0 SHA-256
`ceaf40df1d1551c481fb50e3deb5c3deecad5fd599df5469626b70ddf52a1518`
and `kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a`.
`kubectl version -o json` again reported server v1.34.0 commit
`f28b4c9efbca5c5c0af716d9f2d5702667ee8a45` and client v1.33.1.
The Pod echo image was
`docker.io/library/python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`
(multi-platform index; ARM64 manifest
`sha256:218ad6ba54faeb7f1089f391c597a80c9d69ca88e561f71ebd77fb452d39249b`).
`kubectl get pod -n app db -o jsonpath='{.status.containerStatuses[0].imageID}'`
reported the pinned index digest.

The UDP outcomes below were fixed in `fixture/udp-expected.md` before the
second kind run. The first listener attempt used BusyBox `nc -u -lk -e cat`.
Its first no-policy probe replied, but repeated-client positive controls had
no reply, so those observations were rejected as a probe setup failure. The
corrected fixture uses a Python socket echo loop that handles multiple clients
on UDP/5432 and UDP/443; all four no-policy controls then replied.

## Retained fixture bytes

| File | SHA-256 |
| --- | --- |
| `fixture/workload-udp-python.yaml` | `049e6d3a8fb25a8e247884f1f03107c353c61db094a4d50a56739c29438cde9a` |
| `fixture/allow-udp.yaml` | `3144c1746ad9db67bc99f23e6ee514679f20368c73ab74a670273856af8f372c` |
| `fixture/ingress-widen-udp.yaml` | `a1439669baefe61aa0f304afcdc2c92c0f03b01069386467038f77f7aeac444b` |
| `fixture/default-deny.yaml` | `b2e78763784d66233297e0630f73a2961c6fad7f3c38939576ae1516f43fd139` |
| `fixture/egress-remove.yaml` | `cad6c5bf1906c0b4a2f4b4180c4cb140207067872001c9312dc6fc047407dd69` |
| `evidence/kindnet-udp.log` | `2a6c57912c50869cd929d3e423083528694023b96e2cf8f675ed96c1e0b3d714` |

The three kindnet Pods were `1/1 Running`, zero restarts. The retained log is
the final 250 lines per kindnet Pod. The explicit default-deny control below
shows enforcement active in this run. No kubeconfig bytes are retained.

## Commands and exact reply observations

The cluster was created with `fixture/kind-config.yaml` and the pinned kind
binary/node image above. After correcting the listener fixture:

```sh
kubectl --kubeconfig "$K" apply -f fixture/workload-udp-python.yaml
kubectl --kubeconfig "$K" wait --for=condition=Ready pod/db -n app --timeout=180s
```

`app/db` was `10.244.2.4` on worker2; `app/frontend` was `10.244.1.2`,
`app/batch` was `10.244.1.3`, and `other/frontend` was `10.244.2.3`.
Each fresh UDP probe used this exact command shape, substituting the table's
namespace, Pod and port:

```sh
kubectl --kubeconfig "$K" exec -n NAMESPACE POD -- sh -c \
  'printf "probe\n" | nc -u -w 3 10.244.2.4 PORT'
```

Every command exited 0. An exact `probe` line means the server received and
replied to the datagram. Empty output after the client timeout means no echo
reply; UDP send success alone is never counted as traffic delivery.

| Applied policy state | Probe source → `app/db` | UDP port | Expected | Observed stdout |
| --- | --- | ---: | --- | --- |
| none | `app/frontend` | 5432 | reply control | `probe` |
| none | `app/batch` | 5432 | reply control | `probe` |
| none | `other/frontend` | 5432 | reply control | `probe` |
| none | `app/frontend` | 443 | reply control | `probe` |
| `kubectl apply -f fixture/default-deny.yaml` | `app/frontend` | 5432 | no reply enforcement control | empty |
| `default-deny.yaml` | `app/batch` | 5432 | no reply enforcement control | empty |
| `kubectl apply -f fixture/allow-udp.yaml` | `app/frontend` | 5432 | required reply | `probe` |
| `allow-udp.yaml` | `app/batch` | 5432 | forbidden | empty |
| `allow-udp.yaml` | `other/frontend` | 5432 | forbidden | empty |
| `allow-udp.yaml` | `app/frontend` | 443 | forbidden | empty |
| `kubectl apply -f fixture/ingress-widen-udp.yaml` atop `allow-udp.yaml` | `app/batch` | 5432 | forbidden-flow exposure | `probe` |
| `ingress-widen-udp.yaml` atop `allow-udp.yaml` | `other/frontend` | 5432 | cross-namespace control remains blocked | empty |
| restore `allow-udp.yaml`, then apply `fixture/egress-remove.yaml` | `app/frontend` | 5432 | required-flow loss | empty |

The kind cluster was deleted after evidence capture; `docker ps --filter
name=soundcheck-netpol` returned no containers. These observations support
this one kindnet runtime and do not certify other CNIs, NAT/Service paths,
host-network traffic, existing connections or a convergence-time bound.
