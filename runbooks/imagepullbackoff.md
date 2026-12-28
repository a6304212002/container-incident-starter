# ImagePullBackOff

The diagnostic scripts in this kit are strictly read-only: they only run inspection commands (get, describe, logs, events, inspect, stats) and refuse any command that changes state. They never read Kubernetes Secrets or container environment variables. With --out they refuse to overwrite an existing file unless --force-overwrite is given. Only the Pro drill scripts create or modify resources, and they run only against local disposable Docker containers and local kind clusters.

## Symptoms

STATUS shows ImagePullBackOff or ErrImagePull. Events mention pull failures, not found, or unauthorized.

## Fault layer

Image name, tag, registry authentication, and the node image cache. The kubelet cannot obtain the image, so the container never starts.

## First 5 minutes (read-only)

Describe the Pod and read events. Confirm the image reference and whether the tag exists. Do not print pull secrets.

## Diagnosis commands (tagged)

- `kubectl get pods -n <ns>` — read-only
- `kubectl describe pod <pod> -n <ns>` — read-only
- `kubectl get events -n <ns>` — read-only

## Likely root causes

- The tag does not exist.
- The node cannot reach the registry.
- The image name or digest is mistyped.

## Safe remediation options (tagged + evidence destroyed)

- Correct the image field on the workload — state-changing. Evidence destroyed: none if events were saved.
- Preload the image onto the node — state-changing. Evidence destroyed: none.
- Delete the Pod — destructive. Evidence destroyed: pull-failure events tied to that Pod object may age out; save them first.

## Prevention

- Pin images by digest in release manifests.
- Keep a known-good tag available.
- Alert on ImagePullBackOff separately from CrashLoopBackOff.

## Do NOT

1. Do not delete the failing Pod or container before logs, describe output, and events are saved.
2. Do not run `kubectl get secrets` or dump container environment variables into the incident channel.
3. Do not restart every replica at once; that destroys the crash window and can widen the outage.
4. Do not edit live objects with `kubectl edit` during evidence collection.
5. Do not prune images, volumes, or logs until the evidence pack is stored.
6. Do not follow logs with `-f` from the diagnostic scripts; streaming is rejected so the snapshot stays finite.
