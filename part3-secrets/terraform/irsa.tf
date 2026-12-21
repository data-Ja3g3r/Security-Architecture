# Who reads the secret in the cluster: External Secrets Operator, acting as the
# service account orders/orders-api-eso through a namespaced SecretStore
# (k8s/secretstore.yaml). The app pods run as a different SA with NO AWS access;
# they only see the Kubernetes Secret that ESO writes into their own namespace.
#
# Trust is pinned to exactly one service account in one namespace (sub) and to the
# STS audience (aud). Without the sub condition (the AI draft), every pod in the
# cluster could assume the role.

data "aws_iam_policy_document" "secrets_read_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:sub"
      values   = ["system:serviceaccount:${var.namespace}:${local.eso_service_account}"]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "secrets_read" {
  name                 = "${var.service}-secrets-read"
  description          = "ESO reads ${var.service} secrets for namespace ${var.namespace}"
  assume_role_policy   = data.aws_iam_policy_document.secrets_read_trust.json
  max_session_duration = 3600
  tags                 = local.tags
}

data "aws_iam_policy_document" "secrets_read" {
  statement {
    sid    = "ReadThisServicesSecretsOnly"
    effect = "Allow"
    # GetSecretValue for the value; DescribeSecret lets ESO see version stages.
    actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    # Prefix of THIS service in THIS environment, so new secrets of the service
    # (DEV-GUIDE.md) need no IAM change, and no other service's secret matches.
    resources = [local.service_secrets_arn_pattern]
  }
  statement {
    sid       = "DecryptWithThisServicesKeyViaSecretsManager"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.secrets.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "secrets_read" {
  name   = "read-${var.service}-secrets"
  role   = aws_iam_role.secrets_read.id
  policy = data.aws_iam_policy_document.secrets_read.json
}
