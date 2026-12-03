# Flow 19 example: mTLS from the gateway to the backend

**Shows:** the gateway proves its own identity to a backend with a client certificate, and checks the backend's certificate.

- Backend: NGINX that requires a client certificate from the test CA
- `backend.tls` on the backend Service: CA to trust, SNI, SAN to verify
- `backend.tls.mtlsCertificateRef`: the gateway's client certificate from a `kubernetes.io/tls` Secret
- Step by step: TLS without a client certificate fails, with it succeeds
- Tested in CI: yes

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3, openssl
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder

## Steps

1. Create the base (cluster, agentgateway). This flow needs no IdP.

   ```sh
   ../../common/setup-base.sh
   ```

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forward.

   ```sh
   ../../common/port-forward.sh
   ```

3. Make test certificates and store them.

   ```sh
   ./certs.sh certs
   kubectl create namespace flow-19
   kubectl -n flow-19 create secret tls nginx-server-cert --cert=certs/server.pem --key=certs/server-key.pem
   kubectl -n flow-19 create secret generic nginx-client-ca --from-file=ca.crt=certs/ca.pem
   kubectl -n flow-19 create secret tls gateway-client-cert --cert=certs/client.pem --key=certs/client-key.pem
   ```

4. Deploy the backend and the route.

   ```sh
   kubectl apply -f backend.yaml
   kubectl -n flow-19 rollout status deploy/nginx-mtls
   ```

5. Originate TLS without a client certificate.

   ```sh
   kubectl apply -f tls-only.yaml
   curl -s -w '\n%{http_code}\n' http://localhost:8888/flow-19/ | tail -1
   ```

   Expected: `400` (NGINX: no required SSL certificate was sent).

6. Add the gateway's client certificate.

   ```sh
   kubectl apply -f mtls.yaml
   curl -s http://localhost:8888/flow-19/
   ```

   Expected: `hello from the backend, client certificate: CN=agentgateway-client,O=flow-19`.

   The change, in short:

   ```yaml
   backend:
     tls:
       caCertificateRefs: [ { name: nginx-client-ca, kind: Secret } ]
       sni: nginx-mtls.flow-19.svc.cluster.local
       mtlsCertificateRef: [ { name: gateway-client-cert } ]
   ```

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f mtls.yaml -f backend.yaml
kubectl delete namespace flow-19
rm -rf certs
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [BackendTLS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backendtls/)
