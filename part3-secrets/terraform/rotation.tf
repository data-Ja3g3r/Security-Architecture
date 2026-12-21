# Rotation: AWS's alternating-users ("multi-user") rotation function for
# PostgreSQL, from the Serverless Application Repository.
#
# Why alternating users: orders-api opens new connections with the password it read
# at pod start and never re-reads it (CONTEXT.md). With single-user rotation the
# password changes in the database at once, and every new connection from a pod
# that has not restarted yet fails. With alternating users, rotation N writes a
# new password to the OTHER user (orders_app <-> orders_app_clone) and leaves the
# user that running pods use untouched. That user keeps working for a full
# rotation interval, which is the window in which all pods must restart
# (ROTATION.md: Reloader restarts them within minutes; a check enforces it).
#
# The Lambda's role is created by the SAR template and named
# serverlessrepo-<stack>-...; kms.tf and secret.tf grant access by that prefix.

resource "aws_serverlessapplicationrepository_cloudformation_stack" "db_rotation" {
  name           = "${var.service}-db-rotation"
  application_id = "arn:aws:serverlessrepo:us-east-1:297356227824:applications/SecretsManagerRDSPostgreSQLRotationMultiUser"
  # Pin semantic_version to the version current on the day of the first apply and
  # bump it deliberately; left unset here because I could not check the live
  # catalogue from this environment. Parameter names and the RotationLambdaARN
  # output follow the AWS template and must be re-checked against that version.
  capabilities = ["CAPABILITY_IAM", "CAPABILITY_RESOURCE_POLICY"]

  parameters = {
    functionName          = "${var.service}-db-rotation"
    endpoint              = "https://secretsmanager.${var.region}.amazonaws.com"
    vpcSubnetIds          = join(",", var.rotation_subnet_ids)
    vpcSecurityGroupIds   = var.rotation_security_group_id
    kmsKeyArn             = aws_kms_key.secrets.arn
    masterSecretArn       = var.rds_master_secret_arn
    masterSecretKmsKeyArn = var.rds_master_secret_kms_key_arn
  }

  tags = local.tags
}

resource "aws_secretsmanager_secret_rotation" "db" {
  secret_id           = aws_secretsmanager_secret.db.id
  rotation_lambda_arn = aws_serverlessapplicationrepository_cloudformation_stack.db_rotation.outputs["RotationLambdaARN"]

  rotation_rules {
    automatically_after_days = var.rotation_days
  }

  # Do not rotate the moment this is applied: the first rotation is triggered by
  # hand in a maintenance window, following ROTATION.md.
  rotate_immediately = false
}
