# Part 3, task 3: secrets for orders-api (template for the other services).
#
#   Secrets Manager secret  prod/orders-api/db   encrypted with a per-service CMK
#   IRSA role               orders-api-secrets-read   <- only SA orders/orders-api-eso
#   GitHub OIDC role        gha-orders-api-push       <- only main of the app repo,
#                                                        via the "production" environment
#   Rotation                alternating users (multi-user Lambda), every 30 days
#
# Nothing here grants CI any access to secrets: CI builds and pushes images,
# Argo CD (in-cluster) deploys, External Secrets fetches the values.

data "aws_partition" "current" {}

locals {
  secret_name = "${var.environment}/${var.service}/db"
  # The secret ARN ends in a random 6-character suffix. Policies that must not
  # depend on the secret resource (to avoid cycles) use this pattern.
  secret_arn_pattern = "arn:${data.aws_partition.current.partition}:secretsmanager:${var.region}:${var.account_id}:secret:${local.secret_name}-??????"
  # Any secret of this service (prod/orders-api/*): used in the KMS encryption-context
  # condition so a new secret of the same service (DEV-GUIDE.md) needs no key change.
  service_secrets_arn_pattern = "arn:${data.aws_partition.current.partition}:secretsmanager:${var.region}:${var.account_id}:secret:${var.environment}/${var.service}/*"
  eso_service_account         = "${var.service}-eso" # used by the namespaced SecretStore, not by app pods

  tags = {
    service     = var.service
    environment = var.environment
    owner       = "team-orders"
    managed-by  = "terraform"
  }
}
