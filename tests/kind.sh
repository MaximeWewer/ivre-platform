#!/bin/bash
# Install the chart in a temporary kind cluster that enforces the "restricted"
# Pod Security Standard, then test it. Same image as tests/run.sh.
#
#   tests/kind.sh      KEEP=1 keeps the cluster
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=ivre-platform-test
# Never touch the kubeconfig of the user.
KUBECONFIG=$(mktemp)
export KUBECONFIG

cleanup() {
    local code=$?
    set +e
    if [ "$code" -ne 0 ]; then
        kubectl get pods -A -o wide || true
        kubectl -n ivre get events --sort-by=.lastTimestamp | tail -20 || true
        kubectl -n ivre logs -l app.kubernetes.io/instance=ivre --all-containers --prefix --tail=30 || true
    fi
    if [ -z "${KEEP:-}" ]; then
        kind delete cluster --name "$cluster" >/dev/null 2>&1
        rm -f "$KUBECONFIG"
    else
        echo "export KUBECONFIG=$KUBECONFIG"
    fi
    exit "$code"
}
trap cleanup EXIT

kind create cluster --name "$cluster" --wait 120s
docker save "$IVRE_IMAGE" | docker exec -i "$cluster-control-plane" ctr -n k8s.io images import - >/dev/null

kubectl create namespace ivre
kubectl label namespace ivre pod-security.kubernetes.io/enforce=restricted
kubectl -n ivre apply -f tests/kind-mongodb.yaml
kubectl -n ivre rollout status deployment/mongodb --timeout 5m

helm install ivre charts/ivre -n ivre -f charts/ivre/ci/default-values.yaml --wait --timeout 10m \
    --set "image.repository=${IVRE_IMAGE%:*}" --set-string "image.tag=${IVRE_IMAGE##*:}" \
    --set 'networkPolicy.mongodbEgress[0].to[0].podSelector.matchLabels.app=mongodb' \
    --set 'networkPolicy.mongodbEgress[0].ports[0].port=27017'
helm test ivre -n ivre --timeout 5m

# The image works with a read-only root and no capability: the indexes exist and the CLI answers.
kubectl -n ivre exec deploy/ivre -c web -- /usr/bin/python3 /opt/platform/launcher.py ivre view --count
if kubectl -n ivre exec deploy/ivre -c web -- /usr/bin/python3 -c \
    "import socket; socket.create_connection(('1.1.1.1', 443), 5)" 2>/dev/null; then
    echo "the web pod reaches Internet"; exit 1
fi
echo "all tests passed"
