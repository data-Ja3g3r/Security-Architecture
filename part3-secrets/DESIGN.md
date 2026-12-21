# Part 3, task 2: target design

## From today to target

```mermaid
flowchart LR
  subgraph TODAY[Today]
    D1[Developer] -- value in DM --> PE[Platform engineer<br/>cluster-admin kubeconfig on laptop]
    PE -- kubectl create secret --> KS1[(K8s Secret<br/>orders-api-secrets)]
    PE -- copy --> PM[Password-manager note<br/>all engineers]
    GHA1[GitHub Actions<br/>every PR + main] -- static key gha-deploy<br/>secretsmanager:* , ecr:* --> AWS1[AWS]
    KS1 -- env, read once --> P1[orders-api pods<br/>SA default]
  end

  subgraph TARGET[Target]
    subgraph AWS[AWS account 111122223333]
      SM[(Secrets Manager<br/>prod/orders-api/*)]
      KMS[KMS key<br/>orders-api-secrets]
      ROT[Rotation Lambda<br/>alternating users]
      ECR[(ECR orders-api<br/>immutable tags)]
      RDS[(orders-db<br/>orders_app / orders_app_clone)]
      SM -. encrypted with .- KMS
      ROT -- new password for idle user --> RDS
      ROT -- writes AWSCURRENT --> SM
    end
    subgraph EKS[EKS namespace orders]
      SS[SecretStore<br/>SA orders-api-eso<br/>IRSA: orders-api-secrets-read]
      ES[ExternalSecret<br/>refresh 5m]
      KS2[(K8s Secret orders-api-db)]
      RL[Reloader]
      P2[orders-api pods<br/>SA orders-api, no AWS rights]
      ES --> SS
      ES --> KS2
      KS2 -- change --> RL -- rolling restart --> P2
      KS2 -- env at start --> P2
    end
    SS -- GetSecretValue<br/>prod/orders-api/* only --> SM
    P2 -- connects --> RDS
    DEV[Developer] -- put-secret-value<br/>own service prefix, staging only --> SM
    GHA2[GitHub Actions main<br/>environment: production] -- OIDC, 1h session<br/>gha-orders-api-push --> ECR
    GHA3[GitHub Actions PR] -. no AWS access .-> X[ ]
    ARGO[Argo CD project orders] -- syncs Git --> EKS
  end
```

**Who can read what (target):**

| Identity | Can read | Cannot |
|---|---|---|
| ESO via SA `orders/orders-api-eso` | `prod/orders-api/*` (IAM + KMS context + secret resource policy) | any other service's secret |
| orders-api pods (SA `orders-api`) | the Kubernetes Secret in their own namespace | AWS APIs (no role, no token mounted) |
| Rotation Lambda | `prod/orders-api/db` + the RDS master secret | other secrets |
| GitHub Actions on `main` (production env) | nothing; it can push to ECR `orders-api` | secrets, cluster |
| GitHub Actions on PRs | nothing | AWS entirely |
| Developers | write new values for their service in staging; prod values are generated or written by the service owner through a reviewed path (DEV-GUIDE.md) | read prod values |
| Platform admins | manage keys and stores | read values (resource policy); break-glass role only, with alert |

## Why AWS Secrets Manager + External Secrets for a three-person team

- **Managed and native:** no cluster of our own to run, patch, unseal and back up (Vault would be a fourth product to operate). Encryption, audit (CloudTrail per `GetSecretValue`) and **managed RDS rotation** come with it, and rotation is the hardest part.
- **Same identity model as everything else:** IRSA and IAM, which the team already uses; per-service isolation is an IAM prefix + one KMS key.
- **Developers never handle Kubernetes Secrets or kubeconfigs:** they commit an ExternalSecret (no value) and Argo CD applies it.
- **Cost is small:** $0.40/secret/month, about $10/month for 25 services, plus API calls.
- **Rejected:** *SOPS + KMS* keeps encrypted values in Git (history forever, no rotation, decrypt rights = all values); *Sealed Secrets* same plus a cluster-bound key; *Vault* gives dynamic DB credentials (better than rotation) but costs one engineer to run it well. I would revisit Vault only if we need dynamic credentials across many databases.
