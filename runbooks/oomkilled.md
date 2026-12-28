# OOMKilled

The diagnostic scripts in this kit are strictly read-only: they only run inspection commands (get, describe, logs, events, inspect, stats) and refuse any command that changes state. They never read Kubernetes Secrets or container environment variables. With --out they refuse to overwrite an existing file unless --force-overwrite is given. Only the Pro drill scripts create or modify resources, and they run only against local disposable Docker containers and local kind clusters.

## Symptoms

Pod status or last state shows OOMKilled. Exit code is often 137. Restarts climb while memory stays at the limit.

## Fault layer

Container runtime memory cgroup. The kernel OOM killer or the container runtime stopped the process after the memory limit was reached.

## First 5 minutes (read-only)

Run `scripts/k8s_triage.sh` for the namespace. Save describe output and previous logs. Note the memory limit and the last terminated reason.

## Diagnosis commands (tagged)

- `kubectl get pods -n <ns>` — read-only
- `kubectl describe pod <pod> -n <ns>` — read-only
- `kubectl logs <pod> -n <ns> --previous --tail=200` — read-only
- `kubectl get events -n <ns>` — read-only

## Likely root causes

- Memory limit is lower than the process working set.
- A leak or unbounded cache grows until the cgroup limit.
- A node memory pressure eviction is reported as OOMKilled on the container.

## Safe remediation options (tagged + evidence destroyed)

- Raise the memory limit after evidence is stored — state-changing. Evidence destroyed: none if describe and logs were saved first.
- Restart the Pod after the limit change — reversible. Evidence destroyed: in-memory state; previous logs remain if the runtime keeps them.
- Delete the Pod — destructive. Evidence destroyed: container filesystem and any logs not already collected.

## Prevention

- Set requests and limits from measured working-set data.
- Alert on OOMKilled and restart count.
- Keep previous-container logs long enough for the on-call window.

## Do NOT

1. Do not delete the failing Pod or container before logs, describe output, and events are saved.
2. Do not run `kubectl get secrets` or dump container environment variables into the incident channel.
3. Do not restart every replica at once; that destroys the crash window and can widen the outage.
4. Do not edit live objects with `kubectl edit` during evidence collection.
5. Do not prune images, volumes, or logs until the evidence pack is stored.
6. Do not follow logs with `-f` from the diagnostic scripts; streaming is rejected so the snapshot stays finite.
