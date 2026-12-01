# UDP control expectations, fixed before the second kind run

With the same static Pod labels and direct IPs as the TCP fixture, a UDP echo
listener replies to a datagram carrying `probe`. The first BusyBox listener
attempt failed repeated-client positive controls, so the retained runnable
fixture uses a pinned Python socket listener for each destination port.
The client succeeds only if it receives the exact reply within three seconds;
UDP sender exit status alone is not treated as delivery evidence.

- With no NetworkPolicies, `app/frontend`, `app/batch`, and `other/frontend`
  each receive a reply on UDP/5432; `app/frontend` also receives one on UDP/443.
- With explicit default-deny ingress on `app/db` and egress on
  `app/frontend`, neither `app/frontend` nor `app/batch` receives UDP/5432.
- With the source-derived UDP/5432 ingress and egress pair, only
  `app/frontend -> app/db:UDP/5432` receives a reply. `app/batch` and
  `other/frontend` on UDP/5432 and `app/frontend` on UDP/443 receive none.
- Widening ingress to all same-namespace Pods exposes `app/batch` on UDP/5432
  while `other/frontend` remains blocked. Removing frontend egress loses the
  required reply.

A failed positive control or unexpected reply makes the runtime observation
inconclusive; the model's Allow still denotes NetworkPolicy permission rather
than successful application delivery.
