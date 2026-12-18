# ivre

IVRE, the network recon framework, with its web interface, single sign-on and the import of scan results from a bucket. Distroless, non-root, MongoDB from an operator or your own.

```bash
kubectl -n ivre create secret generic ivre-mongodb --from-literal=url='mongodb://ivre:<password>@mongodb.example/ivre?authSource=ivre'
helm install ivre oci://ghcr.io/maximewewer/charts/ivre -n ivre --set mongodb.existingSecret=ivre-mongodb
```

## What runs

| Workload | Content |
| --- | --- |
| `ivre` | Web interface and API. An init container creates the missing indexes and never deletes data |
| `ivre-import` | CronJob, with `import.enabled`: imports the runs that the `scanner` image left in a bucket |
| `ivre-mongodb` | `MongoDBCommunity` resource, with `mongodb.community.enabled` |

No Secret is created by the chart: every password comes from a Secret of yours.

## MongoDB

Either your own MongoDB, with its URL in a Secret, or a replica set created by the [MongoDB Controllers for Kubernetes](https://github.com/mongodb/mongodb-kubernetes):

```yaml
mongodb:
  community:
    enabled: true
    passwordSecret: ivre-mongodb-password   # key: password
```

The operator must be installed and must watch the namespace. It writes the URL of the `ivre` user in the Secret `<release>-mongodb-ivre-ivre`, which the pods of IVRE read: they start once it exists.

A URL with a password needs `?authSource=<database>`: IVRE does not default to the database of the URL.

## Single sign-on

```yaml
web:
  existingSecret: ivre-web   # key: web-secret, a long random string
jwt:
  jwksUrl: https://teleport.example.com/.well-known/jwks.json
  issuer: teleport.example.com
  audience: http://ivre.ivre.svc.cluster.local:8080
  roles: [analysts]
  adminRoles: [ivre-admins]
```

Every request then needs a valid token of the proxy, or an API key of IVRE. Without `jwt.jwksUrl`, **anyone who reaches the service reads the results**.

## Import

```yaml
import:
  enabled: true
  s3:
    endpoint: https://s3.example.com
    bucket: scan-results
    existingSecret: ivre-s3   # keys: access-key, secret-key
```

The key only needs to read the bucket. Imported runs are remembered in MongoDB, so nothing is written to the bucket: set a lifecycle rule on it.

## Isolation

With `networkPolicy.enabled`, the pods of IVRE only reach MongoDB and the DNS, and nobody reaches the web interface. Open what you need:

| Value | For |
| --- | --- |
| `networkPolicy.ingressFrom` | The proxy or ingress controller in front of the web interface |
| `networkPolicy.mongodbEgress` | Your own MongoDB |
| `networkPolicy.extraEgress` | The public keys of the proxy, and the bucket |

The pods of the `MongoDBCommunity` resource are not covered: they belong to the operator.

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` |  |
| commonLabels | object | `{}` | Labels added to every resource |
| extraConfig | string | `""` | Python lines added to the configuration of IVRE, such as `WEB_LIMIT = 50` |
| fullnameOverride | string | `""` | Override the full name of the resources |
| image.digest | string | `""` |  |
| image.pullPolicy | string | `"IfNotPresent"` |  |
| image.repository | string | `"ghcr.io/maximewewer/ivre"` |  |
| image.tag | string | `""` | Defaults to the appVersion of the chart |
| imagePullSecrets | list | `[]` |  |
| import.enabled | bool | `false` |  |
| import.keepDays | int | `90` | Days of scan history kept, 0 to keep everything |
| import.resources.limits.memory | string | `"2Gi"` |  |
| import.resources.requests.cpu | string | `"100m"` |  |
| import.resources.requests.memory | string | `"256Mi"` |  |
| import.s3.bucket | string | `""` |  |
| import.s3.endpoint | string | `""` | Such as https://s3.example.com |
| import.s3.existingSecret | string | `""` | Secret that holds the keys `access-key` and `secret-key`. Read access is enough |
| import.s3.region | string | `"us-east-1"` |  |
| import.schedule | string | `"*/30 * * * *"` | When to look for new runs |
| import.viewRuns | int | `1` | Number of last runs of each scanner source shown in the web interface |
| ingress.annotations | object | `{}` |  |
| ingress.className | string | `""` |  |
| ingress.enabled | bool | `false` |  |
| ingress.host | string | `""` |  |
| ingress.tlsSecret | string | `""` | Secret of the certificate, in the namespace |
| jwt.adminRoles | list | `[]` | Roles of the proxy that administer IVRE |
| jwt.audience | string | `""` | Expected `aud` claim. With Teleport, the URI of the application |
| jwt.header | string | `"Teleport-Jwt-Assertion"` | Header that holds the token |
| jwt.issuer | string | `""` | Expected `iss` claim |
| jwt.jwksUrl | string | `""` | Public keys of the proxy, such as https://teleport.example.com/.well-known/jwks.json |
| jwt.roles | list | `[]` | Roles of the proxy that may use IVRE |
| mongodb.community.agentResources | object | `{"limits":{"memory":"500Mi"},"requests":{"cpu":"100m","memory":"200Mi"}}` | Resources of the agent that runs next to the server |
| mongodb.community.enabled | bool | `false` | Create a `MongoDBCommunity` resource and use it |
| mongodb.community.extraSpec | object | `{}` | Merged into the `spec` of the resource |
| mongodb.community.images.agent | string | `""` |  |
| mongodb.community.images.readinessProbe | string | `""` |  |
| mongodb.community.images.server | string | `""` |  |
| mongodb.community.images.versionUpgradeHook | string | `""` |  |
| mongodb.community.members | int | `1` | Members of the replica set |
| mongodb.community.passwordSecret | string | `""` | Secret that holds the password of the `ivre` user, under the key `password` |
| mongodb.community.persistence.logsSize | string | `"2Gi"` | Volume of the logs of the server |
| mongodb.community.persistence.size | string | `"50Gi"` |  |
| mongodb.community.persistence.storageClass | string | `""` | Applied to both volumes |
| mongodb.community.resources.limits.memory | string | `"4Gi"` |  |
| mongodb.community.resources.requests.cpu | string | `"250m"` |  |
| mongodb.community.resources.requests.memory | string | `"1Gi"` |  |
| mongodb.community.version | string | `"8.0.17"` | Version of the MongoDB server |
| mongodb.existingSecret | string | `""` | Secret that holds the URL of your own MongoDB, such as `mongodb://user:password@host/ivre?authSource=ivre` |
| mongodb.secretKey | string | `"url"` | Key of the URL in this Secret |
| nameOverride | string | `""` | Override the chart name in the labels |
| networkPolicy.enabled | bool | `true` | Isolate the pods of IVRE, and let only them reach the database of `mongodb.community` |
| networkPolicy.extraEgress | list | `[]` | Other egress rules, as NetworkPolicy egress rules: public keys of the proxy, bucket |
| networkPolicy.ingressFrom | list | `[]` | Who reaches the web interface, as NetworkPolicy peers. Empty: nobody but `helm test` |
| networkPolicy.mongodbEgress | list | `[]` | Egress rules to your own MongoDB. Not needed with `mongodb.community.enabled` |
| nodeSelector | object | `{}` |  |
| podAnnotations | object | `{}` |  |
| podSecurityContext | object | `{"fsGroup":65532,"fsGroupChangePolicy":"OnRootMismatch","runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Applied to every pod |
| priorityClassName | string | `""` |  |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true}` | Applied to every container |
| serviceAccount.create | bool | `true` |  |
| serviceAccount.name | string | `""` |  |
| tolerations | list | `[]` |  |
| web.existingSecret | string | `""` | Secret that holds the key `web-secret`, a long random string that signs the sessions. Turns on the accounts of IVRE: needed by single sign-on and by API keys |
| web.replicas | int | `1` |  |
| web.resources.limits.memory | string | `"2Gi"` |  |
| web.resources.requests.cpu | string | `"100m"` |  |
| web.resources.requests.memory | string | `"256Mi"` |  |
| web.service.port | int | `8080` |  |
| web.service.type | string | `"ClusterIP"` |  |
| web.workers | int | `2` | Worker processes of the web server |
