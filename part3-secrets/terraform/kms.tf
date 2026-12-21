# One customer-managed key per service. Separation: key admins can manage the key
# but cannot decrypt; readers can decrypt only through Secrets Manager, only for
# this service's secrets (encryption context), and only from this account.
#
# Deliberately NO "arn:aws:iam::<account>:root / kms:*" statement (the AI draft's
# only statement): it would let any IAM policy in the account grant kms:Decrypt on
# this key, so the key policy would no longer be the place to read who can decrypt.

locals {
  rotation_role_arn_pattern = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:role/serverlessrepo-${var.service}-db-rotation-*"
}

data "aws_iam_policy_document" "secrets_key" {
  statement {
    sid    = "KeyAdministrationNoDataAccess"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = var.key_admin_role_arns
    }
    actions = [
      "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*",
      "kms:Update*", "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*",
      "kms:TagResource", "kms:UntagResource",
      "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:RotateKeyOnDemand",
    ]
    resources = ["*"] # in a key policy, "*" means "this key"
  }

  statement {
    sid    = "DecryptViaSecretsManagerForThisServiceOnly"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.secrets_read.arn]
    }
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [var.account_id]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:SecretARN"
      values   = [local.service_secrets_arn_pattern]
    }
  }

  statement {
    # The rotation Lambda reads the current value and writes the new one.
    # Its role is created by the SAR stack (rotation.tf); matched by name prefix.
    sid    = "RotationLambdaViaSecretsManager"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = [local.rotation_role_arn_pattern]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [var.account_id]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:SecretARN"
      values   = [local.secret_arn_pattern]
    }
  }

  statement {
    # Whoever writes a secret value must be able to encrypt: platform admins
    # (first value, ROTATION.md step 2) and the service's write-only secret writer
    # role (DEV-GUIDE.md). Only via Secrets Manager; neither can decrypt.
    sid    = "EncryptViaSecretsManagerForWriters"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = concat(var.key_admin_role_arns, var.secret_writer_role_arns)
    }
    actions   = ["kms:GenerateDataKey", "kms:Encrypt"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "secrets" {
  description             = "${var.service} secrets (Secrets Manager)"
  enable_key_rotation     = true # yearly rotation of the key material, transparent to callers
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.secrets_key.json
  tags                    = local.tags
}

resource "aws_kms_alias" "secrets" {
  name          = "alias/${var.service}-secrets"
  target_key_id = aws_kms_key.secrets.key_id
}
