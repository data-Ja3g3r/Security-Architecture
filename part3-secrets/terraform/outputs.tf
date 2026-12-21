output "secret_arn" {
  value = aws_secretsmanager_secret.db.arn
}

output "secrets_read_role_arn" {
  description = "Annotate SA orders/orders-api-eso with eks.amazonaws.com/role-arn = this"
  value       = aws_iam_role.secrets_read.arn
}

output "ci_push_role_arn" {
  description = "role-to-assume in ci/deploy.yml"
  value       = aws_iam_role.ci_push.arn
}

output "kms_key_arn" {
  value = aws_kms_key.secrets.arn
}
