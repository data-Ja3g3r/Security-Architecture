# CI without long-lived keys. GitHub Actions exchanges its OIDC token for a
# 1-hour session of this role. Replaces the IAM user gha-deploy and its key.
#
# Trust is pinned to:
#   aud = sts.amazonaws.com
#   sub = repo:<org>/<repo>:environment:production
# GitHub issues the "environment:production" subject only to jobs that run in the
# production environment, which has a branch rule (main only) and required
# reviewers. A pull request, a fork or another repository cannot get this subject,
# so it cannot assume the role. (AI draft: "repo:learnapp/platform-gitops:*"
# matched every branch and every pull_request run.)
#
# Permissions: push images to ONE repository. No Secrets Manager, no EKS: Argo CD
# pulls from Git, so CI never talks to the cluster.

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  # AWS validates GitHub's certificate against its own trust store; the thumbprint
  # is kept only for older tooling that requires the field.
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
  tags            = local.tags
}

data "aws_iam_policy_document" "ci_push_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals" # exact match, no wildcard
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_app_repo}:environment:production"]
    }
  }
}

resource "aws_iam_role" "ci_push" {
  name                 = "gha-${var.service}-push"
  description          = "GitHub Actions: push ${var.service} images from main (production environment)"
  assume_role_policy   = data.aws_iam_policy_document.ci_push_trust.json
  max_session_duration = 3600
  tags                 = local.tags
}

data "aws_iam_policy_document" "ci_push" {
  statement {
    sid       = "EcrLogin"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"] # account-level API, no resource-level scoping exists
    resources = ["*"]
  }
  statement {
    sid    = "PushToThisRepositoryOnly"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage", # needed by `docker push` to check existing manifests
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
    ]
    resources = ["arn:${data.aws_partition.current.partition}:ecr:${var.region}:${var.account_id}:repository/${var.ecr_repository}"]
  }
}

resource "aws_iam_role_policy" "ci_push" {
  name   = "push-${var.ecr_repository}"
  role   = aws_iam_role.ci_push.id
  policy = data.aws_iam_policy_document.ci_push.json
}
