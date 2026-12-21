# The secret holds the full connection identity, not only the password:
# {"engine":"postgres","host":...,"port":5432,"dbname":...,"username":...,"password":...}
# With alternating-user rotation the USERNAME changes too (orders_app <-> orders_app_clone),
# so the app must read DB_USER from the secret, not from a literal in the Deployment.
#
# No secret value lives in Terraform state: the first value is written once by the
# platform admin (`aws secretsmanager put-secret-value`, ROTATION.md step 1); after
# that only the rotation Lambda writes it.

resource "aws_secretsmanager_secret" "db" {
  name                    = local.secret_name
  description             = "${var.service} Postgres credentials (rotated, alternating users)"
  kms_key_id              = aws_kms_key.secrets.arn
  recovery_window_in_days = 30
  tags                    = merge(local.tags, { data-class = "credential", rotation = "${var.rotation_days}d" })
}

# Resource policy: a second gate, independent of IAM. Even a principal with
# secretsmanager:* on * (today's gha-deploy user) cannot read this value.
data "aws_iam_policy_document" "db_secret" {
  statement {
    sid    = "DenyReadExceptReaderAndRotation"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      # Break-glass: humans read a prod value only through the audited break-glass role.
      values = [aws_iam_role.secrets_read.arn, local.rotation_role_arn_pattern, var.break_glass_role_arn]
    }
  }
}

resource "aws_secretsmanager_secret_policy" "db" {
  secret_arn          = aws_secretsmanager_secret.db.arn
  policy              = data.aws_iam_policy_document.db_secret.json
  block_public_policy = true
}
