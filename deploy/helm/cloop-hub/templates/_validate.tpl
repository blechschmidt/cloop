{{/*
Render-time refusals.

These live in their own template, included first thing by deployment.yaml,
because a guard that sits inside a conditionally-rendered file is a guard that
disappears exactly when someone turns that file off. The OIDC-issuer check
used to live in configmap.yaml, which meant `--set config.fromConfigMap=false
--set oidc.enabled=true` rendered clean and produced a hub with SSO "enabled"
and no issuer.

Everything here fails the render rather than warning. A warning during
`helm install` scrolls past; a hub that is open scrolls past too, for longer.
*/}}
{{- define "cloop-hub.validate" -}}

{{/* --- secrets ------------------------------------------------------- */}}
{{- if and .Values.secrets.create .Values.secrets.existingSecret }}
{{- fail "secrets.create and secrets.existingSecret are mutually exclusive: one generates a Secret from values, the other points at yours. Pick one." }}
{{- end }}

{{- if not (or .Values.secrets.create .Values.secrets.existingSecret) }}
{{- fail "no secret source configured. CLOOP_SECRET_KEY protects every brokered credential and CLOOP_UI_TOKEN is what keeps the dashboard closed before SSO exists; the hub must not start without them.\nSet secrets.existingSecret to a Secret you created, or secrets.create=true for evaluation." }}
{{- end }}

{{- if .Values.secrets.create }}
{{- if not .Values.secrets.secretKey }}
{{- fail "secrets.create is true but secrets.secretKey is empty. This is the secret broker's master key; generate one with:\n  head -c32 /dev/urandom | base64 | tr -d '='" }}
{{- end }}
{{- if and .Values.secrets.previousSecretKey (eq (toString .Values.secrets.previousSecretKey) (toString .Values.secrets.secretKey)) }}
{{- fail "secrets.previousSecretKey is secrets.secretKey. A change of root runs the new key as secretKey and the old one as previousSecretKey; the hub refuses two copies of one key." }}
{{- end }}
{{/*
  Without OIDC the bearer token is the *only* thing between the network and
  the dashboard. An empty one is not "no token configured", it is
  authentication switched off: cloop treats an empty Server.Token as "no auth
  required" and serves /api/state to anyone who can route to the port. The
  chart used to render this happily, and NOTES.txt then told the operator to
  read a token that did not exist.
*/}}
{{- if and (not .Values.oidc.enabled) (not .Values.secrets.uiToken) }}
{{- fail "secrets.create is true, oidc.enabled is false, and secrets.uiToken is empty — that installs a hub with NO authentication at all.\nEither set secrets.uiToken:\n  head -c32 /dev/urandom | base64 | tr -d '='\nor enable oidc." }}
{{- end }}
{{- end }}

{{/* --- kms (Task 20433) ---------------------------------------------- */}}
{{- $kms := include "cloop-hub.kms" . | fromJson }}
{{- if $kms.enabled }}
{{- if not .Values.config.fromConfigMap }}
{{- fail "kms.enabled is true but config.fromConfigMap is false, so secrets.kms never reaches the hub: it would seal under CLOOP_SECRET_KEY while this chart reports a KMS.\nSet config.fromConfigMap=true." }}
{{- end }}
{{- if eq $kms.provider "kmsv2" }}
{{- if and $kms.plugin.enabled (not $kms.plugin.image) }}
{{- fail "kms.provider is kmsv2 and kms.plugin.enabled is true, but kms.plugin.image is empty: set the vendor's KMS v2 plugin image (pinned by digest) and the args that make it listen at kms.kmsv2.socketDir/kms.kmsv2.socketName — or set kms.plugin.enabled=false if the socket is provided another way." }}
{{- end }}
{{- if not (hasPrefix "/" $kms.kmsv2.socketDir) }}
{{- fail "kms.kmsv2.socketDir must be an absolute path." }}
{{- end }}
{{- else if eq $kms.provider "transit" }}
{{- if or (not $kms.transit.address) (not $kms.transit.key) }}
{{- fail "kms.provider is transit: kms.transit.address and kms.transit.key are both required." }}
{{- end }}
{{- if and $kms.transit.tokenSecret.name $kms.transit.kubernetes.role }}
{{- fail "kms.transit.tokenSecret.name and kms.transit.kubernetes.role both say how the hub authenticates to Vault; keep one." }}
{{- end }}
{{- if not (or $kms.transit.tokenSecret.name $kms.transit.kubernetes.role) }}
{{- fail "kms.provider is transit and neither kms.transit.tokenSecret.name nor kms.transit.kubernetes.role is set: the hub would have no Vault token." }}
{{- end }}
{{- else }}
{{- fail (printf "kms.provider must be kmsv2 or transit (got %q)." $kms.provider) }}
{{- end }}
{{- if and $kms.movingFromPassphrase $kms.previous }}
{{- fail "kms.movingFromPassphrase and kms.previous both name a previous root; a change of root moves from one root to one other." }}
{{- end }}
{{- else if or $kms.movingFromPassphrase $kms.previous }}
{{- if $kms.movingFromPassphrase }}
{{- fail "kms.movingFromPassphrase is set and kms.enabled is false: the passphrase is the only root, so there is nothing to move onto." }}
{{- end }}
{{- end }}

{{/* --- oidc ---------------------------------------------------------- */}}
{{- if .Values.oidc.enabled }}
{{- if not .Values.oidc.issuer }}
{{- fail "oidc.enabled is true but oidc.issuer is empty. Discovery has nowhere to go, and the hub refuses to start rather than silently falling back to token auth." }}
{{- end }}
{{- if not .Values.config.fromConfigMap }}
{{- fail "oidc.enabled is true but config.fromConfigMap is false, so no OIDC settings reach the hub at all — it would start with SSO off and this chart would report it as on.\nSet config.fromConfigMap=true, or configure OIDC in the config the hub keeps on its volume." }}
{{- end }}
{{- end }}

{{/* --- service account ----------------------------------------------- */}}
{{/*
  serviceAccount.create=false with rbac.create=true used to bind the executor
  Role to the namespace's "default" ServiceAccount — granting pod
  create/delete in the workload namespace to every Pod in this namespace that
  does not name a ServiceAccount. Silent, and exactly backwards.
*/}}
{{- if and .Values.executor.kubernetes.enabled .Values.executor.kubernetes.rbac.create }}
{{- if and (not .Values.serviceAccount.create) (not .Values.serviceAccount.name) }}
{{- fail "serviceAccount.create is false and serviceAccount.name is empty, so the executor RoleBinding would target the namespace's \"default\" ServiceAccount — granting Pod create/delete in the workload namespace to every Pod here that does not name one.\nSet serviceAccount.name to the account the hub actually runs as." }}
{{- end }}
{{- end }}

{{- if and .Values.executor.kubernetes.enabled (not .Values.serviceAccount.automountServiceAccountToken) }}
{{- fail "executor.kubernetes.enabled is true but serviceAccount.automountServiceAccountToken is false. In-cluster mode authenticates with the projected token; without it the executor cannot start anything." }}
{{- end }}

{{/* --- autoscaling (Task 20532) ---------------------------------------
  A HorizontalPodAutoscaler that cannot do its job fails quietly: it holds the
  Deployment where it is and says why only in its own events. Each refusal
  here is a value set that would install one like that, or one that would act
  on something other than what the values say.
*/}}
{{- $as := include "cloop-hub.autoscaling" . | fromJson }}
{{- $asKeys := list "enabled" "minReplicas" "maxReplicas" "targetCPUUtilizationPercentage" "targetMemoryUtilizationPercentage" "metrics" "behavior" }}
{{- range $k, $_ := (default dict .Values.autoscaling) }}
{{- if not (has $k $asKeys) }}
{{- fail (printf "autoscaling.%s is not a setting of this chart, which knows %s. A misspelt key would be ignored without a word, and the autoscaler would run on the default it was meant to change." $k (join ", " $asKeys)) }}
{{- end }}
{{- end }}
{{- if $as.enabled }}
{{- range $k := list "minReplicas" "maxReplicas" "targetCPUUtilizationPercentage" "targetMemoryUtilizationPercentage" }}
{{- if not (regexMatch "^[0-9]+$" (toString (get $as $k))) }}
{{- fail (printf "autoscaling.%s is %q; it must be a whole number, 0 or more. The autoscaler takes integers, and a value Helm reads otherwise would reach it as something else." $k (toString (get $as $k))) }}
{{- end }}
{{- end }}
{{- $min := int $as.minReplicas }}
{{- $max := int $as.maxReplicas }}
{{- if lt $min 1 }}
{{- fail (printf "autoscaling.minReplicas is %d. The autoscaler never goes below it, and a hub with no replica answers nothing: no dashboard, no edge agent, no run's git proxy. Set it to 1 or more." $min) }}
{{- end }}
{{- if lt $max $min }}
{{- fail (printf "autoscaling.maxReplicas (%d) is below autoscaling.minReplicas (%d)." $max $min) }}
{{- end }}
{{- if and (eq (int $as.targetCPUUtilizationPercentage) 0) (eq (int $as.targetMemoryUtilizationPercentage) 0) (empty $as.metrics) }}
{{- fail "autoscaling.enabled is true with nothing to scale on: targetCPUUtilizationPercentage and targetMemoryUtilizationPercentage are 0 and metrics is empty. Kubernetes would quietly scale on 80% CPU instead, which is not what these values say.\nSet a target, or list a metric." }}
{{- end }}
{{- range $direction, $_ := (default dict $as.behavior) }}
{{- if not (has $direction (list "scaleUp" "scaleDown")) }}
{{- fail (printf "autoscaling.behavior.%s is not a direction; the autoscaler's behavior has scaleUp and scaleDown." $direction) }}
{{- end }}
{{- end }}
{{- /*
  A Utilization target is a percentage of what the Pod requests, which
  Kubernetes sums over every container in it (or reads from one, for a
  ContainerResource metric) and cannot compute when a container has none: the
  autoscaler then holds the replicas where they are and says why only in its
  events. A container's limit counts, because Kubernetes takes it as the
  request when none is set. The containers are the hub, the KMS plugin when
  it runs, and any added beside it.
*/}}
{{- $containers := list (dict "name" "hub" "path" "resources" "resources" (default dict .Values.resources)) }}
{{- if and $kms.enabled (eq $kms.provider "kmsv2") $kms.plugin.enabled }}
{{- $containers = append $containers (dict "name" "kms-plugin" "path" "kms.plugin.resources" "resources" (default dict $kms.plugin.resources)) }}
{{- end }}
{{- range $i, $c := $kms.plugin.extraContainers }}
{{- $containers = append $containers (dict "name" (toString (default "" (get (default dict $c) "name"))) "path" (printf "kms.plugin.extraContainers[%d].resources" $i) "resources" (default dict (get (default dict $c) "resources"))) }}
{{- end }}
{{- /* Each target: what it reads, from which containers ("" for all). */}}
{{- $percentages := list }}
{{- range $res, $pct := dict "cpu" (int $as.targetCPUUtilizationPercentage) "memory" (int $as.targetMemoryUtilizationPercentage) }}
{{- if gt $pct 0 }}
{{- $percentages = append $percentages (dict "resource" $res "container" "" "what" (printf "autoscaling targets %s at %d%% of what the Pod requests" $res $pct)) }}
{{- end }}
{{- end }}
{{- range $i, $m := $as.metrics }}
{{- if not (and (kindIs "map" $m) (has (toString (get $m "type")) (list "Resource" "Pods" "Object" "External" "ContainerResource"))) }}
{{- fail (printf "autoscaling.metrics[%d] is not an autoscaling/v2 metric: each entry is a map whose type is Resource, Pods, Object, External or ContainerResource, with the matching section beside it." $i) }}
{{- end }}
{{- $t := get $m "type" }}
{{- if has $t (list "Resource" "ContainerResource") }}
{{- $spec := default dict (get $m (ternary "resource" "containerResource" (eq $t "Resource"))) }}
{{- if eq (toString (dig "target" "type" "" $spec)) "Utilization" }}
{{- $res := toString (default "" (get $spec "name")) }}
{{- $percentages = append $percentages (dict "resource" $res "container" (toString (default "" (get $spec "container"))) "what" (printf "autoscaling.metrics[%d] targets %s utilization" $i $res)) }}
{{- end }}
{{- end }}
{{- end }}
{{- range $p := $percentages }}
{{- $matched := false }}
{{- range $c := $containers }}
{{- if or (eq $p.container "") (eq $p.container $c.name) }}
{{- $matched = true }}
{{- $amount := or (get (default dict (get $c.resources "requests")) $p.resource) (get (default dict (get $c.resources "limits")) $p.resource) }}
{{- if not $amount }}
{{- fail (printf "%s, and %s has neither requests.%s nor limits.%s. Kubernetes computes the percentage of what each container requests, and with none the autoscaler cannot: it holds the replicas where they are and reports FailedGetResourceMetric in its events.\nSet %s.requests.%s (a LimitRange's default is invisible to the chart, so state it here)." $p.what $c.path $p.resource $p.resource $c.path $p.resource) }}
{{- end }}
{{- end }}
{{- end }}
{{- if not $matched }}
{{- $names := list }}
{{- range $c := $containers }}
{{- $names = append $names $c.name }}
{{- end }}
{{- fail (printf "%s of container %q, which the hub Pod does not run; its containers are %s." $p.what $p.container (join ", " $names)) }}
{{- end }}
{{- end }}
{{- end }}

{{/* --- replicas -------------------------------------------------------
  Every replica is a member of one hub cluster serving one SQLite database
  (docs/architecture/hub-cluster.md). What makes that work is the shared
  database, so the refusals are about storage: a Pod on its own emptyDir is a
  separate hub with a separate database, and a volume only one Pod may mount
  leaves the others unable to start. SQLite's WAL additionally needs every
  process on one kernel; deployment.yaml pins the replicas to one node for that.
  An autoscaler that may add replicas counts as more than one.
*/}}
{{- if include "cloop-hub.coexist" . }}
{{- if not .Values.persistence.enabled }}
{{- fail "more than one hub Pod can run at once (replicaCount > 1, an autoscaler whose maxReplicas is above 1, or strategy.type=RollingUpdate), but persistence.enabled is false — each Pod would get its own emptyDir and so its own database: separate hubs behind one Service, each showing a different set of projects and runs.\nEnable persistence so the replicas share one volume." }}
{{- end }}
{{- if eq .Values.persistence.accessMode "ReadWriteOncePod" }}
{{- fail "more than one hub Pod can run at once, but persistence.accessMode is ReadWriteOncePod: only one of them could mount the volume, and the rest would never start.\nUse ReadWriteOnce — the replicas are pinned to one node, which is what ReadWriteOnce allows." }}
{{- end }}
{{- end }}

{{/* --- credential monitors (Task 20385) -------------------------------
  The git proxy and the kube guard are security controls a sandbox's traffic
  is routed through. Every refusal here is a combination that would render a
  hub whose monitor cannot start, cannot be reached, or cannot be trusted — and
  each of those fails at a sandbox's first clone or first kubectl, far from
  the values file that caused it.
*/}}
{{- $mon := .Values.executor }}
{{- $gp := include "cloop-hub.gitProxy" . | fromJson }}
{{- $kg := include "cloop-hub.kubeGuard" . | fromJson }}
{{- $mt := include "cloop-hub.monitorTLS" . | fromJson }}
{{- if include "cloop-hub.monitorsEnabled" . }}
{{- if not .Values.config.fromConfigMap }}
{{- fail "executor.gitProxy or executor.kubeGuard is enabled but config.fromConfigMap is false, so neither section reaches the hub: it would start with no monitor and this chart would report one.\nSet config.fromConfigMap=true." }}
{{- end }}
{{- $sources := 0 }}
{{- range $on := list $mt.auto (ne (toString $mt.existingSecret) "") $mt.selfSigned }}
{{- if $on }}{{- $sources = add1 $sources }}{{- end }}
{{- end }}
{{- if gt $sources 1 }}
{{- fail "executor.monitorTLS.auto, existingSecret and selfSigned are mutually exclusive: the hub issues the certificate, your Secret names one, or the chart generates one. Pick one." }}
{{- end }}
{{- if eq $sources 0 }}
{{- fail "executor.gitProxy or executor.kubeGuard is enabled but has no certificate. The session token a sandbox presents rides every request, and cleartext would publish it rather than deliver it — the hub refuses to start a monitor without TLS.\nSet executor.monitorTLS.auto=true to have the hub issue it from its own CA, executor.monitorTLS.existingSecret to a kubernetes.io/tls Secret for the Service's names (cert-manager), or executor.monitorTLS.selfSigned=true." }}
{{- end }}
{{- if and $mt.auto (or $mt.caBundle $mt.workloadCAConfigMap $mt.publiclyTrusted) }}
{{- fail "executor.monitorTLS.auto has the hub issue the monitors' certificates from its own CA and hand it to every workload Pod, so caBundle, workloadCAConfigMap and publiclyTrusted would each describe a certificate that is not the one in use. Unset them, or use existingSecret." }}
{{- end }}
{{- if and $mt.selfSigned (or $mt.caBundle $mt.workloadCAConfigMap $mt.publiclyTrusted) }}
{{- fail "executor.monitorTLS.selfSigned has the chart generate and deliver its own CA, so caBundle, workloadCAConfigMap and publiclyTrusted would each describe a certificate that is not the one in use. Unset them, or use existingSecret." }}
{{- end }}
{{- with $mt.caBundle }}
{{- if not (contains "-----BEGIN CERTIFICATE-----" .) }}
{{- fail "executor.monitorTLS.caBundle is not a PEM certificate (no BEGIN CERTIFICATE line). It is the CA that signed the monitors' certificate, as PEM." }}
{{- end }}
{{- end }}
{{- end }}
{{- range $name, $m := dict "gitProxy" $gp "kubeGuard" $kg }}
{{- if $m.enabled }}
{{- with $m.advertiseURL }}
{{- if not (regexMatch "^https://[^/@?#[:space:]]+/?$" .) }}
{{- fail (printf "executor.%s.advertiseURL %q must be an https:// base URL with no path, query or credentials. It is what a sandbox dials, with a session token on every request: http would publish the token, and a path would be read as part of every repository's." $name .) }}
{{- end }}
{{- end }}
{{- $port := int $m.port }}
{{- if or (lt $port 1) (gt $port 65535) (eq $port 8080) }}
{{- fail (printf "executor.%s.port %d is not usable: it must be a TCP port other than 8080, which the dashboard listens on." $name $port) }}
{{- end }}
{{- $minutes := int (default 0 $m.sessionMinutes) }}
{{- if or (lt $minutes 0) (gt $minutes 720) }}
{{- fail (printf "executor.%s.sessionMinutes %d is outside 0..720. A session is a live credential; one that outlives a working day is indistinguishable from handing the sandbox the credential itself." $name $minutes) }}
{{- end }}
{{- end }}
{{- end }}
{{- if and $gp.enabled $kg.enabled (eq (int $gp.port) (int $kg.port)) }}
{{- fail (printf "executor.gitProxy.port and executor.kubeGuard.port are both %d; each monitor needs its own port." (int $gp.port)) }}
{{- end }}
{{- if and $gp.enabled $mon.kubernetes.enabled (not (include "cloop-hub.workloadGitCA" .)) (not $mt.publiclyTrusted) (not $mt.auto) }}
{{- fail "executor.gitProxy is enabled for the Kubernetes executor, but nothing delivers the proxy's CA to the workload Pods, so every Pod's git would refuse its certificate at the first clone.\nWith executor.monitorTLS.existingSecret, set one of:\n  executor.monitorTLS.caBundle             the CA as PEM; the chart delivers it\n  executor.monitorTLS.workloadCAConfigMap  a ConfigMap you maintain in the workload namespace (trust-manager)\n  executor.monitorTLS.publiclyTrusted=true the certificate chains to a CA the workload image already trusts" }}
{{- end }}
{{- if and $mon.kubernetes.enabled $mon.kubernetes.egressFilter.enabled }}
{{- /* As ints: --set yields int64, a values file float64, and has compares types. */}}
{{- $open := list }}
{{- range $mon.kubernetes.egressFilter.ports }}
{{- $open = append $open (int .) }}
{{- end }}
{{- range $name, $m := dict "gitProxy" $gp "kubeGuard" $kg }}
{{- if and $m.enabled (not (has (int $m.port) $open)) }}
{{- fail (printf "executor.kubernetes.egressFilter is enabled but its ports do not include executor.%s.port (%d), so a workload Pod could not reach the monitor its credential was routed through.\nAdd %d to executor.kubernetes.egressFilter.ports, and the hub Pods' range (the pod CIDR) to executor.kubernetes.egressFilter.cidrs." $name (int $m.port) (int $m.port)) }}
{{- end }}
{{- end }}
{{- end }}

{{/* --- storage -------------------------------------------------------- */}}
{{- if and (not .Values.persistence.enabled) .Values.persistence.existingClaim }}
{{- fail "persistence.existingClaim is set but persistence.enabled is false, so the claim would be ignored and the hub would run on an emptyDir — discarding every project, task and sealed secret on restart, while appearing to use your volume." }}
{{- end }}

{{- end -}}
