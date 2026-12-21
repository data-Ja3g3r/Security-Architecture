# Add a new secret in 3 steps

You need a new secret (an API key, a password) for your service. You can ship it today, without a ticket, and nobody needs to send a value in chat.

**Before you start:** your service already has a SecretStore (the platform team sets one up per namespace). Secret names follow `<env>/<service>/<name>`, for example `prod/orders-api/stripe`. Your service can read every secret under its own prefix and nothing else, so you do not need an IAM change.

## 1. Store the value in AWS Secrets Manager

**Staging:** log in with SSO (role `orders-developer`) and run:

```sh
aws secretsmanager create-secret --name staging/orders-api/stripe \
  --kms-key-id alias/orders-api-secrets --secret-string file://stripe.json
rm stripe.json
```

Use a file, not `--secret-string '{...}'`, so the value does not end up in your shell history.

**Production:** you do not need to see the prod value. The person who owns the account at the vendor pastes the key directly into the Secrets Manager console under `prod/orders-api/stripe` (role `orders-secret-writer`, write-only: it can create and update values but not read them). If the value is a password that we generate, ask for it to be created with `--generate-secret` instead.

## 2. Reference it from Git

In `platform-gitops/apps/orders-api/`, copy `externalsecret.yaml` to `externalsecret-stripe.yaml` and change three lines:

```yaml
metadata:
  name: orders-api-stripe          # 1. a new name
spec:
  target:
    name: orders-api-stripe        # 2. the Kubernetes Secret it writes
  dataFrom:
    - extract:
        key: prod/orders-api/stripe   # 3. your secret
```

Delete the `template:` block. Every JSON key in the secret then becomes a variable. In the Deployment, add the Secret to `envFrom` and to the Reloader annotation:

```yaml
metadata:
  annotations:
    secret.reloader.stakater.com/reload: "orders-api-db,orders-api-stripe"
...
          envFrom:
            - secretRef: {name: orders-api-db}
            - secretRef: {name: orders-api-stripe}
```

These files contain only the *name* of the secret, never the value, so they can be reviewed like any other code.

## 3. Open a pull request

Your team lead approves it, as for any change in your folder. After the merge, Argo CD applies it to staging, and to prod when you promote. Within 5 minutes the value is in the Kubernetes Secret, and Reloader restarts your pods one at a time.

**Check:** run `kubectl -n orders get externalsecret` and look for `SecretSynced=True`. If you see `SecretSyncedError`, the most common cause is a typo in the name or the property.

## Rules

- Never put a value in `values.yaml`, a ConfigMap or a CI variable. The pre-commit hook and CI (gitleaks) will stop you.
- To rotate, update the value in Secrets Manager. Pods restart by themselves.
- Leaked something? Post in `#security` right away. Rotating it is a 5-minute job, and nobody will blame you.
