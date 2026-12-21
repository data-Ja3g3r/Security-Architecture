# mTLS on the public ALB: only clients presenting a certificate from our private
# origin-pull CA (i.e. Cloudflare, configured in cloudflare.tf) complete the TLS
# handshake. This is what stops another Cloudflare customer from routing traffic
# to our ALB through their own, unprotected zone: they pass the IP allowlist in
# alb-sg.tf but cannot present our client certificate.
#
# The ALB is created by the AWS Load Balancer Controller (name k8s-public-ingress),
# so the listener is configured from the Ingress, not from Terraform:
#   alb.ingress.kubernetes.io/mutual-authentication: >-
#     [{"port":443,"mode":"verify","trustStore":"<aws_lb_trust_store.cloudflare_origin_pull.arn>"}]
# ROLLOUT.md starts with mode "passthrough" (log the client cert, reject nothing).

variable "origin_pull_ca_bucket" {
  type        = string
  description = "S3 bucket holding the PEM bundle of our private origin-pull CA (public cert only)"
  default     = "learnapp-pki-public"
}

resource "aws_lb_trust_store" "cloudflare_origin_pull" {
  name                             = "cloudflare-origin-pull"
  ca_certificates_bundle_s3_bucket = var.origin_pull_ca_bucket
  ca_certificates_bundle_s3_key    = "origin-pull/ca-bundle.pem"
}
