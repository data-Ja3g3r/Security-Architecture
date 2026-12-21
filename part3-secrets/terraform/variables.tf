variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster"
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path, without https://"
  type        = string
  default     = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "github_repo" {
  type    = string
  default = "learnapp/platform-gitops"
}

variable "rds_instance_identifier" {
  type    = string
  default = "orders-db"
}

# ---- Added for the working example ------------------------------------------

variable "service" {
  description = "Service this module instance is for. The module is the template for ~25 services."
  type        = string
  default     = "orders-api"
}

variable "namespace" {
  description = "Kubernetes namespace of the service"
  type        = string
  default     = "orders"
}

variable "environment" {
  description = "Environment; part of the secret name and of the GitHub OIDC subject"
  type        = string
  default     = "prod"
}

variable "key_admin_role_arns" {
  description = "Roles that administer the KMS key (no data access). SSO platform-admin role."
  type        = list(string)
  default     = ["arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_PlatformAdmin_0123456789abcdef"]
}

variable "ecr_repository" {
  description = "ECR repository CI may push to"
  type        = string
  default     = "orders-api"
}

variable "rotation_subnet_ids" {
  description = "Private subnets (with a Secrets Manager VPC endpoint) for the rotation Lambda"
  type        = list(string)
  default     = ["subnet-0aaa1111bbbb22223", "subnet-0ccc3333dddd44445"]
}

variable "rotation_security_group_id" {
  description = "SG of the rotation Lambda; orders-db SG allows 5432 from it"
  type        = string
  default     = "sg-0123456789abcdef0"
}

variable "rds_master_secret_arn" {
  description = "RDS-managed master user secret of orders-db (manage_master_user_password), used only by the rotation Lambda to alter the two app users"
  type        = string
  default     = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:rds!db-0123abcd-4567-89ef-0123-456789abcdef-AbCdEf"
}

variable "rds_master_secret_kms_key_arn" {
  description = "KMS key of the RDS-managed master secret"
  type        = string
  default     = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555"
}

variable "rotation_days" {
  description = "Rotation interval. Each user's password stays valid for two intervals (alternating users)."
  type        = number
  default     = 30
}

variable "break_glass_role_arn" {
  description = "Emergency role (MFA, two-person approval, alerting on use) allowed to read prod secret values"
  type        = string
  default     = "arn:aws:iam::111122223333:role/break-glass-secrets-read"
}

variable "github_app_repo" {
  description = "Repository that builds the orders-api image (CI pushes to ECR from its main branch only)"
  type        = string
  default     = "learnapp/orders-api"
}

variable "secret_writer_role_arns" {
  description = "Write-only roles (PutSecretValue/CreateSecret on the service prefix, no GetSecretValue) used by service owners to store prod values"
  type        = list(string)
  default     = ["arn:aws:iam::111122223333:role/orders-secret-writer"]
}
