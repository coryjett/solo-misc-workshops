# Flow mTLS example: client certificates at the gateway

**Shows:** clients prove who they are with a certificate in the TLS handshake, before any HTTP request.

- A dedicated Gateway `flow-mtls` with an HTTPS listener on 8443
- `spec.tls.frontend.default.validation`: only client certificates from the trusted CA
- No certificate, or one from another CA: the handshake fails, no HTTP status at all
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

2. Make test certificates (a trusted CA, a server certificate, a client certificate, and an untrusted CA with its own client).

   ```sh
   ./certs.sh certs
   ```

   Expected: the files are listed, including `ca.pem`, `server.pem` and `client.pem`.

3. Store the server certificate and the client CA.

   ```sh
   kubectl -n agentgateway-system create secret tls flow-mtls-server --cert=certs/server.pem --key=certs/server-key.pem
   kubectl -n agentgateway-system create configmap flow-mtls-ca --from-file=ca.crt=certs/ca.pem
   ```

4. Deploy the echo backend, the Gateway and the route.

   ```sh
   kubectl create namespace flow-mtls
   kubectl -n flow-mtls apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n agentgateway-system wait --for=condition=Programmed gateway/flow-mtls --timeout=300s
   ```

   Expected: `condition met`.

   The listener validation, in short:

   ```yaml
   tls:
     frontend:
       default:
         validation:
           mode: AllowValidOnly
           caCertificateRefs: [ { name: flow-mtls-ca, kind: ConfigMap, group: "" } ]
   ```

5. In a second terminal, port-forward the mTLS Gateway.

   ```sh
   kubectl -n agentgateway-system port-forward svc/flow-mtls 8443:8443
   ```

6. Call with the trusted client certificate.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' --cacert certs/ca.pem \
     --cert certs/client.pem --key certs/client-key.pem https://localhost:8443/hello
   ```

   Expected: `200`.

7. Call without a certificate, then with the untrusted one.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' --cacert certs/ca.pem https://localhost:8443/hello
   curl -s -o /dev/null -w '%{http_code}\n' --cacert certs/ca.pem \
     --cert certs/rogue-client.pem --key certs/rogue-client-key.pem https://localhost:8443/hello
   ```

   Expected: `000` twice. The TLS handshake fails, so there is no HTTP response.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl -n agentgateway-system delete secret flow-mtls-server
kubectl -n agentgateway-system delete configmap flow-mtls-ca
kubectl delete namespace flow-mtls
rm -rf certs
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Mutual TLS listeners](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/setup/listeners/mtls/)
