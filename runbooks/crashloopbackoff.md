# CrashLoopBackOff

The diagnostic scripts in this kit are strictly read-only: they only run inspection commands (get, describe, logs, events, inspect, stats) and refuse any command that changes state. They never read Kubernetes Secrets or container environment variables. With --out they refuse to overwrite an existing file unless --force-overwrite is given. Only the Pro drill scripts create or modify resources, and they run only against local disposable Docker containers and local kind clusters.

## Symptoms

STATUS shows CrashLoopBackOff. Restart count increases. The Pod may briefly show Running or Error between attempts.

## Fault layer

Application process and kubelet restart backoff. The container starts, exits, and kubelet waits longer between attempts.

## First 5 minutes (read-only)

Capture current and previous logs, describe the Pod, and read namespace events. Identify the exit code before changing the workload.

## Diagnosis commands (tagged)

- `kubectl get pods -n <ns>` — read-only
- `kubectl logs <pod> -n <ns> --previous --tail=200` — read-only
- `kubectl describe pod <pod> -n <ns>` — read-only
- `kubectl get events -n <ns>` — read-only

## Likely root causes

- The process exits because of a missing file, bad argument, or failed dependency.
- A probe kills the container and kubelet restarts it.
- The image entrypoint is wrong for this environment.

## Safe remediation options (tagged + evidence destroyed)

- Correct the configuration in the owning Deployment — state-changing. Evidence destroyed: none if logs were saved.
- Roll back to the previous ReplicaSet — reversible. Evidence destroyed: none on the old ReplicaSet objects if they are retained.
- Delete the Pod — destructive. Evidence destroyed: container filesystem and uncollected logs.

## Prevention

- Fail the deploy when the process cannot start in a smoke check.
- Keep previous logs available.
- Alert on CrashLoopBackOff rather than only on replica count.

## Do NOT

1. Do not delete the failing Pod or container before logs, describe output, and events are saved.
2. Do not run `kubectl get secrets` or dump container environment variables into the incident channel.
3. Do not restart every replica at once; that destroys the crash window and can widen the outage.
4. Do not edit live objects with `kubectl edit` during evidence collection.
5. Do not prune images, volumes, or logs until the evidence pack is stored.
6. Do not follow logs with `-f` from the diagnostic scripts; streaming is rejected so the snapshot stays finite.
